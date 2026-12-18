import os
from pathlib import Path
import runpy

import pytest

server = runpy.run_path(str(Path(__file__).parents[1] / "vpn" / "openvpn_control.py"))


def test_native_marker_requires_exact_same_operation(tmp_path):
    fd = os.open(tmp_path, os.O_DIRECTORY)
    try:
        assert server["marker"](fd, "42", "a" * 32, create=True)
        assert server["marker"](fd, "42", "a" * 32, create=True)
        assert not server["marker"](fd, "42", "b" * 32, create=True)
        assert (tmp_path / "42").read_text() == "a" * 32 + "\n"
        (tmp_path / "43").symlink_to(tmp_path / "42")
        with pytest.raises(OSError):
            server["marker"](fd, "43", "a" * 32, create=True)
    finally:
        os.close(fd)


def test_native_management_never_kills_ambiguous_or_unrevoked():
    cls = server["Management"]
    for ids, marked in [([17, 18], True), ([17], False)]:
        endpoint = type("Endpoint", (), {"clients": lambda self, account: ids,
                                          "send": lambda *_: pytest.fail("must not send")})()
        assert cls.disconnect(endpoint, "lab-a", lambda: marked) == "session_unknown"


def test_native_management_kills_only_resolved_cid_and_checks_absence():
    cls = server["Management"]
    issued = []
    statuses = iter(([17], []))
    endpoint = type("Endpoint", (), {
        "clients": lambda self, account: next(statuses),
        "send": lambda self, command: issued.append(command),
        "line": lambda self: "SUCCESS: client-kill command succeeded",
    })()
    assert cls.disconnect(endpoint, "lab-a", lambda: True) == "disconnected"
    assert issued == ["client-kill 17 HALT"]


def test_strict_request_guards():
    with pytest.raises(ValueError):
        server["decode"](b'{"asset_id":10,"asset_id":11}')
    assert server["private_ip"]("127.0.0.1")
    assert server["private_ip"]("172.19.0.51")
    assert not server["private_ip"]("0.0.0.0")
    assert not server["private_ip"]("100.64.0.1")


def test_gate_rejects_another_leaf_with_same_cn_and_denies_marker(tmp_path, monkeypatch):
    gate = server["verify_peer"]
    monkeypatch.setitem(gate.__globals__, "inventory", lambda *_: {"bindings": [
        {"account": "lab-a", "serial": "42", "fingerprint": "a" * 64}
    ]})
    monkeypatch.setitem(gate.__globals__, "directory",
                        lambda *_: os.open(tmp_path, os.O_DIRECTORY))
    values = {"X509_0_CN": "lab-a", "tls_serial_0": "42",
              "tls_digest_sha256_0": ":".join(["AA"] * 32)}
    assert gate("unused", "unused", "unused", "0", values)
    assert not gate("unused", "unused", "unused", "0", {**values, "tls_serial_0": "43"})
    assert not gate("unused", "unused", "unused", "0",
                    {**values, "tls_digest_sha256_0": ":".join(["BB"] * 32)})
    (tmp_path / "42").touch()
    assert not gate("unused", "unused", "unused", "0", values)


def test_profile_requires_exact_gate_crl_and_local_management():
    parse = server["parse_server_config"]
    generation = "a" * 64
    args = "/etc/enroll.json", generation, "/var/lib/revoked", "/run/vpn/ctl", "/opt/adapter"
    cfg = f"""ca /etc/ca.crt
verify-client-cert require
remote-cert-tls client
x509-track CN
script-security 2
tls-verify "/opt/adapter verify-peer /etc/enroll.json {generation} /var/lib/revoked"
crl-verify /var/lib/revoked dir
management /run/vpn/ctl unix
"""
    parse(cfg.encode(), *args)
    for candidate in (
        cfg + "duplicate-cn\n", cfg + "config other.conf\n",
        cfg + "x509-username-field OU\n", cfg + "auth-user-pass-verify file via-file\n",
        cfg.replace("crl-verify /var/lib/revoked dir", "crl-verify /tmp/other dir"),
        cfg.replace("management /run/vpn/ctl unix", "management 127.0.0.1 1195"),
        cfg.replace("/opt/adapter", "/opt/wrong-adapter"),
    ):
        with pytest.raises(ValueError):
            parse(candidate.encode(), *args)


@pytest.mark.parametrize(("observations", "expected"), [
    (([17], [17], [17], []), "disconnected"),
    (([17],), "session_unknown"),
    (([17], [18]), "session_unknown"),
])
def test_halt_status_poll_is_bounded_and_never_resends(monkeypatch, observations, expected):
    from itertools import chain, repeat
    from types import SimpleNamespace
    disconnect = server["Management"].disconnect
    clock = [0.0]
    ids = iter(chain(observations, repeat(observations[-1])))
    issued = []
    calls = []

    def advance(delay):
        clock[0] += delay

    def clients(_account):
        calls.append(clock[0])
        return next(ids)

    monkeypatch.setitem(disconnect.__globals__, "time",
                        SimpleNamespace(monotonic=lambda: clock[0], sleep=advance))
    conn = SimpleNamespace(clients=clients, send=issued.append,
                           line=lambda: "SUCCESS: client-kill command succeeded")
    assert disconnect(conn, "lab-a", lambda: True) == expected
    assert issued == ["client-kill 17 HALT"]
    assert clock[0] <= 7.0
    assert len(calls) <= 19
    if observations == ([17],):
        assert clock[0] == 7.0
    if observations[-1] == [18]:
        assert len(calls) == 2
