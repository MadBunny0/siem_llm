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


@pytest.fixture
def controller(tmp_path, monkeypatch):
    cls = server["Control"]
    namespace = cls.run.__globals__
    lab = {
        "server": "lab",
        "bindings": [
            {"asset_id": 11, "asset_name": "sample", "account": "alpha",
             "serial": "42", "fingerprint": "a" * 64},
            {"asset_id": 11, "asset_name": "sample", "account": "beta",
             "serial": "43", "fingerprint": "b" * 64},
        ],
    }
    sessions = {"alpha": [17], "beta": [23]}

    class LabManagement:
        def __init__(self, path, profile):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def clients(self, account):
            return sessions[account]

        def disconnect(self, account, verify):
            assert verify()
            sessions[account] = []
            return "disconnected"

    monkeypatch.setitem(namespace, "pinned_file", lambda *_: (namespace["json"].dumps(lab).encode(), 0))
    monkeypatch.setitem(namespace, "directory", lambda *_: os.open(tmp_path, os.O_DIRECTORY))
    monkeypatch.setitem(namespace, "Management", LabManagement)
    return cls("inventory", "a" * 64, "markers", "management", object()), lab, sessions


def test_binding_resolves_exact_account_on_a_shared_asset(controller):
    ctl, lab, _ = controller
    asset = {"asset_id": 11, "asset_name": "sample"}
    for binding in lab["bindings"]:
        assert ctl.run("/v1/binding", {**asset, "account": binding["account"]})["binding"] == binding
    for invalid in (asset, {**asset, "account": "unknown"}, {**asset, "asset_name": "other", "account": "alpha"}):
        with pytest.raises(ValueError):
            ctl.run("/v1/binding", invalid)
    lab["bindings"].pop()
    assert ctl.run("/v1/binding", asset)["binding"] == lab["bindings"][0]


@pytest.mark.parametrize(("field", "value"), [
    ("asset_name", "wrong-name"), ("asset_id", 12), ("account", "alpha"),
    ("serial", "42"), ("fingerprint", "a" * 64),
])
def test_inventory_rejects_conflicting_identifiers(controller, field, value):
    ctl, lab, _ = controller
    lab["bindings"][1][field] = value
    with pytest.raises(ValueError, match="ambiguous inventory"):
        ctl.run("/v1/binding", {"asset_id": 11, "asset_name": "sample", "account": "alpha"})


def effect_request(ctl, operation_id="a" * 32):
    return {**ctl.run("/v1/binding", {"asset_id": 11, "asset_name": "sample", "account": "alpha"}),
            "operation_id": operation_id}


def test_reconcile_restore_and_repeat_without_touching_other_certificate(controller, tmp_path):
    ctl, _, sessions = controller
    first = effect_request(ctl)
    later = effect_request(ctl, "b" * 32)

    assert ctl.run("/v1/status", first)["state"] == "clear"
    assert ctl.run("/v1/revoke", first)["state"] == "revoked"
    assert ctl.run("/v1/status", first)["state"] == "blocked_session_active"
    assert sessions == {"alpha": [17], "beta": [23]}
    assert ctl.run("/v1/disconnect", first)["state"] == "disconnected"
    assert ctl.run("/v1/status", first)["state"] == "blocked_session_absent"
    assert sessions == {"alpha": [], "beta": [23]}

    assert ctl.run("/v1/restore", first)["state"] == "restored"
    assert ctl.run("/v1/status", first)["state"] == "restored"
    assert ctl.run("/v1/restore", first)["state"] == "restored"
    assert ctl.run("/v1/revoke", first)["state"] == "not_revoked"
    assert not (tmp_path / "42").exists()

    assert ctl.run("/v1/revoke", later)["state"] == "revoked"
    assert ctl.run("/v1/status", first)["state"] == "foreign_block"
    assert ctl.run("/v1/restore", first)["state"] == "restore_rejected"
    assert ctl.run("/v1/disconnect", first)["state"] == "session_unknown"
    assert (tmp_path / "42").read_text() == "b" * 32 + "\n"
    assert not (tmp_path / "43").exists()


@pytest.mark.parametrize("stage", ["revoke", "restore"])
def test_failed_directory_sync_reconciles_effect_without_repeating_mutation(controller, monkeypatch, stage):
    import stat

    ctl, _, _ = controller
    request = effect_request(ctl)
    if stage == "restore":
        assert ctl.run("/v1/revoke", request)["state"] == "revoked"
    expected_unknown = {"revoke": "revoke_unknown", "restore": "restore_unknown"}[stage]
    expected_final = {"revoke": "blocked_session_active", "restore": "restored"}[stage]
    fsync = os.fsync

    def fail_directory(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("fake storage error")
        fsync(fd)

    with monkeypatch.context() as changes:
        changes.setattr(os, "fsync", fail_directory)
        assert ctl.run(f"/v1/{stage}", request)["state"] == expected_unknown
        assert ctl.run("/v1/status", request)["state"] == "status_unknown"
    assert ctl.run("/v1/status", request)["state"] == expected_final


def test_parallel_writer_cannot_observe_or_change_pending_state(controller, tmp_path):
    import fcntl

    ctl, _, _ = controller
    request = effect_request(ctl)
    fd = os.open(tmp_path, os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for endpoint in ("/v1/status", "/v1/revoke", "/v1/disconnect", "/v1/restore"):
            with pytest.raises(BlockingIOError):
                ctl.run(endpoint, request)
        assert not list(tmp_path.iterdir())
    finally:
        os.close(fd)


def test_management_diagnostic_omits_raw_exception_and_enrollment(controller, caplog, monkeypatch):
    ctl, _, _ = controller

    class InvalidPeer:
        def __init__(self, *_):
            raise server["Invalid"]("unexpected OpenVPN executable")

    monkeypatch.setitem(ctl.run.__globals__, "Management", InvalidPeer)
    with caplog.at_level("INFO", logger="siem-vpn"):
        outcome = ctl.run("/v1/revoke", effect_request(ctl))
    assert outcome["state"] == "not_revoked"
    assert "reason=daemon_binary" in caplog.text
    for sensitive in ("unexpected OpenVPN executable", "alpha", "sample", "fingerprint"):
        assert sensitive not in caplog.text


def test_launch_preflight_rechecks_fresh_config_before_openvpn_is_spawned(monkeypatch):
    from types import SimpleNamespace

    clock = [0]
    reads = []
    preflight = server["DaemonProfile"].wait_ready

    def config():
        reads.append(clock[0])
        return 0

    def sleep(delay):
        clock[0] += round(delay * 10**9)

    monkeypatch.setitem(preflight.__globals__, "time", SimpleNamespace(
        monotonic=lambda: clock[0] / 10**9, time_ns=lambda: clock[0], sleep=sleep,
    ))
    monkeypatch.setitem(preflight.__globals__, "os", SimpleNamespace(sysconf=lambda _: 100))
    preflight(SimpleNamespace(config=config))
    assert reads == [0, 70_000_000]


def test_launch_preflight_rejects_future_timestamp(monkeypatch):
    from types import SimpleNamespace

    preflight = server["DaemonProfile"].wait_ready
    monkeypatch.setitem(preflight.__globals__, "time", SimpleNamespace(
        monotonic=lambda: 0.0, time_ns=lambda: 0, sleep=lambda _: pytest.fail("unbounded wait"),
    ))
    with pytest.raises(ValueError, match="clock has not settled"):
        preflight(SimpleNamespace(config=lambda: 10**12))
