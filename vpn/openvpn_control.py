#!/usr/bin/env python3
"""Dedicated OpenVPN Community access-revocation service, off unless launched."""
import argparse
import csv
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import os
import re
import shlex
import socket
import ssl
import stat
import struct
import sys
import time

PROFILE = "openvpn-community-v1"
SLUG = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}"
HEX = r"[a-f0-9]"
MAX_JSON = 4096
MAX_STATUS = 65536
DISCONNECT_VERIFY_SECONDS = 7.0
STATUS_INTERVAL = 0.4
OPS = {"/v1/binding", "/v1/revoke", "/v1/disconnect"}


class Invalid(ValueError):
    """Invalid or stale request, enrollment or provisioned state."""


def match(regex, value):
    return type(value) is str and re.fullmatch(regex, value) is not None


def fields(obj, keys):
    if type(obj) is not dict or set(obj) != set(keys.split()):
        raise Invalid("unexpected fields")


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise Invalid("duplicate field")
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)


def asset(obj):
    if (type(obj["asset_id"]) is not int or not 1 <= obj["asset_id"] <= 2147483647
            or not match(SLUG, obj["asset_name"])):
        raise Invalid("invalid asset")


def validate_binding(obj):
    fields(obj, "asset_id asset_name account serial fingerprint")
    asset(obj)
    if (not match(SLUG, obj["account"])
            or not match(r"[1-9][0-9]{0,47}", obj["serial"])
            or int(obj["serial"]).bit_length() > 159
            or not match(HEX + "{64}", obj["fingerprint"])):
        raise Invalid("invalid certificate binding")


def directory(path, *, immutable=False):
    """Walk canonical absolute paths without following symlinks."""
    parts = path.split("/")
    if not path.startswith("/") or any(p in {"", ".", ".."} for p in parts[1:]):
        raise Invalid("invalid provisioned path")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_RDONLY
    fd = os.open("/", flags)
    owners = {0} if immutable else {0, os.geteuid()}
    try:
        for part in parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid not in owners or info.st_mode & 0o022:
                raise Invalid("unsafe provisioned directory")
        return fd
    except BaseException:
        os.close(fd)
        raise


def pinned_file(path, expected):
    parent, name = os.path.split(path)
    dfd = directory(parent, immutable=True)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=dfd)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o022 or info.st_nlink != 1):
                raise Invalid("unsafe pinned file")
            data = stream.read(65537)
    finally:
        os.close(dfd)
    if len(data) > 65536 or hashlib.sha256(data).hexdigest() != expected:
        raise Invalid("pinned file changed")
    return data, info.st_ctime_ns


def inventory(path, expected):
    data, _ = pinned_file(path, expected)
    result = decode(data)
    fields(result, "server bindings")
    if (not match(SLUG, result["server"]) or type(result["bindings"]) is not list
            or not 1 <= len(result["bindings"]) <= 256):
        raise Invalid("invalid inventory")
    for binding in result["bindings"]:
        validate_binding(binding)
    for key in ("asset_id", "asset_name", "account", "serial", "fingerprint"):
        if len({b[key] for b in result["bindings"]}) != len(result["bindings"]):
            raise Invalid("ambiguous inventory")
    return result


def verify_peer(path, generation, revoked, depth, env):
    if not match(r"[0-9]{1,3}", depth):
        return False
    data = inventory(path, generation)
    dfd = directory(revoked)
    try:
        if depth != "0":
            return True  # OpenVPN checks the chain against the dedicated CA.
        cn = env.get("X509_0_CN")
        serial = env.get("tls_serial_0")
        digest = env.get("tls_digest_sha256_0", "").replace(":", "").lower()
        if not any((b["account"], b["serial"], b["fingerprint"]) == (cn, serial, digest)
                   for b in data["bindings"]):
            return False
        # Reinforce native crl-verify if a malformed marker exists.
        try:
            os.stat(serial, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            return True
        return False
    finally:
        os.close(dfd)


def marker(dfd, serial, operation, *, create=False):
    if create:
        try:
            fd = os.open(serial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o640, dir_fd=dfd)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as stream:
                stream.write(operation.encode("ascii") + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.fsync(dfd)
    fd = os.open(serial, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == os.geteuid() and not info.st_mode & 0o022
                and stream.read(34) == operation.encode("ascii") + b"\n")


# Deliberately narrow server profiles: no nested configs, runtime scripts other
# than the pinned gate, chroot, credential remapping or weaker certificate auth.
OPTIONAL_CONFIG = {
    "server", "topology", "dev", "proto", "local", "port", "cert", "key", "dh",
    "verb", "disable-dco", "persist-key", "persist-tun", "keepalive",
    "management-client-user", "user", "group",
}


def parse_server_config(raw, inventory_path, generation, revoked, management, gate):
    directives = {}
    for line in raw.decode("utf-8").splitlines():
        # Reject OpenVPN syntax not shared by shlex. Values only contain
        # simple, absolute, pre-provisioned paths or literal safe tokens.
        if not line.strip() or line.lstrip().startswith(("#", ";")):
            continue
        if not re.fullmatch(r'[A-Za-z0-9._/ ":\t-]+', line):
            raise Invalid("unsupported server config syntax")
        name, *args = shlex.split(line)
        if name in directives:
            raise Invalid("duplicate server directive")
        directives[name] = args
    expected = {
        "verify-client-cert": ["require"], "remote-cert-tls": ["client"],
        "x509-track": ["CN"], "script-security": ["2"],
        "tls-verify": [f"{gate} verify-peer {inventory_path} {generation} {revoked}"],
        "crl-verify": [revoked, "dir"], "management": [management, "unix"],
    }
    if any(directives.get(k) != v for k, v in expected.items()):
        raise Invalid("unverified server profile")
    if set(directives) - (OPTIONAL_CONFIG | set(expected) | {"ca"}):
        raise Invalid("unsupported server directive")
    ca = directives.get("ca") or []
    if len(ca) != 1 or not ca[0].startswith("/"):
        raise Invalid("explicit dedicated CA path required")


class DaemonProfile:
    def __init__(self, path, digest, binary, inventory_path, generation, revoked, management):
        self.path, self.digest, self.binary = path, digest, binary
        gate = os.path.abspath(__file__)
        for executable in (self.binary, gate):
            father, leaf = os.path.split(executable)
            fd = directory(father, immutable=True)
            try:
                mode = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
                if (not stat.S_ISREG(mode.st_mode) or mode.st_uid != 0
                        or mode.st_mode & 0o022 or not mode.st_mode & 0o111):
                    raise Invalid("untrusted executable")
            finally:
                os.close(fd)
        self.parameters = inventory_path, generation, revoked, management, gate
        self.config()

    def config(self):
        raw, updated = pinned_file(self.path, self.digest)
        parse_server_config(raw, *self.parameters)
        return updated

    def attest(self, conn):
        # Linux kernel identifies the process owning *this very connection*.
        # Read only fixed metadata for that one local process, never environ,
        # descriptors, certificate material, or arbitrary request paths.
        ident = struct.Struct("iII")
        pid, uid, _ = ident.unpack(conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, ident.size))
        if pid <= 1 or uid not in {0, os.geteuid()}:
            raise Invalid("unexpected OpenVPN management peer")
        fd = os.open(f"/proc/{pid}", os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if os.readlink("exe", dir_fd=fd) != self.binary:
                raise Invalid("unexpected OpenVPN executable")
            def metadata(name):
                sub = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
                with os.fdopen(sub, "rb") as stream:
                    return stream.read(4097)
            argv = metadata("cmdline").split(b"\0")
            if argv not in ([os.fsencode(self.binary), b"--config", os.fsencode(self.path), b""],
                            [os.fsencode(os.path.basename(self.binary)), b"--config",
                             os.fsencode(self.path), b""]):
                raise Invalid("unexpected OpenVPN launch arguments")
            proc_stat = metadata("stat").rpartition(b") ")[2].split()
            if len(proc_stat) <= 19 or not proc_stat[19].isdigit():
                raise Invalid("missing OpenVPN start metadata")
            hz = os.sysconf("SC_CLK_TCK")
            started = (time.time_ns() - time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                       + int(proc_stat[19]) * 10**9 // hz)
            if self.config() >= started:
                raise Invalid("OpenVPN configuration changed after launch")
        finally:
            os.close(fd)


class Management:
    def __init__(self, path, profile):
        self.profile = profile
        self.socket = socket.socket(socket.AF_UNIX)
        self.deadline = time.monotonic() + 2.5
        self.buffer = b""
        self.remaining = MAX_STATUS
        self.path = path

    def __enter__(self):
        try:
            parent, name = os.path.split(self.path)
            fd = directory(parent)
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid not in {0, os.geteuid()}:
                    raise Invalid("invalid management socket")
                self.timeout()
                self.socket.connect(f"/proc/self/fd/{fd}/{name}")
            finally:
                os.close(fd)
            self.profile.attest(self.socket)
            if not self.line().startswith(">INFO:OpenVPN Management Interface"):
                raise Invalid("unexpected management greeting")
            return self
        except BaseException:
            self.socket.close()
            raise

    def __exit__(self, *_):
        self.socket.close()

    def timeout(self):
        delay = self.deadline - time.monotonic()
        if delay <= 0:
            raise TimeoutError
        self.socket.settimeout(delay)

    def line(self):
        while b"\n" not in self.buffer:
            self.timeout()
            chunk = self.socket.recv(min(4096, self.remaining))
            if not chunk:
                raise Invalid("truncated management response")
            self.remaining -= len(chunk)
            self.buffer += chunk
        line, _, self.buffer = self.buffer.partition(b"\n")
        return line.decode("utf-8").rstrip("\r")

    def send(self, command):
        self.timeout()
        self.socket.sendall(command.encode("ascii") + b"\n")

    def clients(self, account):
        self.remaining = MAX_STATUS
        self.send("status 3")
        header, result, all_ids = None, [], set()
        while True:
            line = self.line()
            if line == "END":
                if header is None:
                    raise Invalid("missing status header")
                return result
            if line.startswith(">"):
                continue
            row = next(csv.reader([line], delimiter="\t"))
            if row[:2] == ["HEADER", "CLIENT_LIST"]:
                if header is not None or len(row) != len(set(row)):
                    raise Invalid("ambiguous status header")
                header = row[2:]
                if "Common Name" not in header or "Client ID" not in header:
                    raise Invalid("missing status identity")
            elif row[0] == "CLIENT_LIST":
                if header is None or len(row) != len(header) + 1:
                    raise Invalid("malformed status row")
                values = dict(zip(header, row[1:]))
                cid = values["Client ID"]
                if not match(r"[0-9]{1,10}", cid) or int(cid) in all_ids:
                    raise Invalid("invalid session ID")
                all_ids.add(int(cid))
                if values["Common Name"] == account:
                    result.append(int(cid))
            elif row[0] not in {"TITLE", "TIME", "HEADER", "ROUTING_TABLE", "GLOBAL_STATS"}:
                raise Invalid("invalid status response")

    def disconnect(self, account, check_marker):
        ids = self.clients(account)
        if not ids:
            return "no_session"
        if len(ids) != 1 or not check_marker():
            return "session_unknown"
        self.send(f"client-kill {ids[0]} HALT")
        while (line := self.line()).startswith(">"):
            pass
        if not line.startswith("SUCCESS:"):
            return "session_unknown"
        # OpenVPN may retain the row for its delayed HALT delivery. Re-read
        # only this management connection; never send a second HALT or
        # retarget to a different CID. Limit both elapsed time and reads.
        self.deadline = time.monotonic() + DISCONNECT_VERIFY_SECONDS
        for _ in range(1 + int(DISCONNECT_VERIFY_SECONDS / STATUS_INTERVAL)):
            if not check_marker() or time.monotonic() >= self.deadline:
                break
            observed = self.clients(account)
            if not observed:
                if time.monotonic() < self.deadline and check_marker():
                    return "disconnected"
                break
            if observed != ids:
                break
            time.sleep(min(STATUS_INTERVAL, max(0.0, self.deadline - time.monotonic())))
        return "session_unknown"


class Control:
    def __init__(self, path, generation, revoked, management, profile):
        self.profile = profile
        self.path, self.generation, self.revoked, self.management = path, generation, revoked, management
        inventory(path, generation)
        os.close(directory(revoked))

    def run(self, endpoint, obj):
        data = inventory(self.path, self.generation)
        if endpoint == "/v1/binding":
            fields(obj, "asset_id asset_name")
            asset(obj)
            wanted = obj
        else:
            fields(obj, "profile server generation binding operation_id")
            if ((obj["profile"], obj["server"], obj["generation"]) !=
                    (PROFILE, data["server"], self.generation)
                    or not match(HEX + "{32}", obj["operation_id"])):
                raise Invalid("invalid request identity")
            validate_binding(obj["binding"])
            wanted = obj["binding"]
        dfd = directory(self.revoked)
        try:
            binding = next((b for b in data["bindings"]
                            if all(b[k] == v for k, v in wanted.items())), None)
            if binding is None:
                raise Invalid("binding unavailable")
            result = dict(profile=PROFILE, server=data["server"], generation=self.generation,
                          binding=binding)
            if endpoint == "/v1/binding":
                return result
            serial, operation = binding["serial"], obj["operation_id"]
            result["operation_id"] = operation
            if endpoint == "/v1/revoke":
                try:
                    with Management(self.management, self.profile) as control:
                        control.clients(binding["account"])
                        try:
                            state = "revoked" if marker(dfd, serial, operation, create=True) else "revoke_unknown"
                        except OSError:
                            state = "revoke_unknown"
                except (Invalid, OSError, UnicodeError, csv.Error):
                    state = "not_revoked"  # No write attempted.
            else:
                state = "session_unknown"
                try:
                    if marker(dfd, serial, operation):
                        with Management(self.management, self.profile) as control:
                            state = control.disconnect(binding["account"], lambda: marker(dfd, serial, operation))
                except (Invalid, OSError, UnicodeError, csv.Error):
                    pass
            return dict(result, state=state)
        finally:
            os.close(dfd)


class Request(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass  # Never log client data, certificate identity, or exception content.

    def reply(self, status, result):
        data = json.dumps(result, separators=(",", ":")).encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path not in OPS:
            return self.reply(404, {"error": "unknown_route"})
        try:
            sizes = self.headers.get_all("Content-Length") or []
            if (len(sizes) != 1 or not match(r"[1-9][0-9]{0,3}", sizes[0])
                    or int(sizes[0]) > MAX_JSON or self.headers.get_all("Transfer-Encoding")
                    or self.headers.get("Content-Type") != "application/json"):
                raise Invalid("invalid body")
            raw = self.rfile.read(int(sizes[0]))
            if len(raw) != int(sizes[0]):
                raise Invalid("incomplete body")
            request = decode(raw)
            result = self.server.control.run(self.path, request)
        except (ValueError, UnicodeError, RecursionError):
            return self.reply(409, {"error": "request_not_verified"})
        except OSError:
            return self.reply(503, {"error": "service_unavailable"})
        self.reply(200, result)


class PrivateServer(HTTPServer):
    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(2)
        try:
            return self.tls.wrap_socket(conn, server_side=True), addr
        except OSError:
            conn.close()
            raise

    def handle_error(self, *_):
        pass


def private_ip(value):
    addr = ipaddress.IPv4Address(value)
    return any(addr in ipaddress.IPv4Network(x) for x in
               ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="mode", required=True)
    server = subs.add_parser("serve")
    verifier = subs.add_parser("verify-peer")
    for sub in (server, verifier):
        sub.add_argument("inventory")
        sub.add_argument("generation")
        sub.add_argument("revoked")
    verifier.add_argument("depth")
    verifier.add_argument("subject")  # supplied by OpenVPN; never used as identity
    for name in ("management", "bind", "cert", "key", "ca",
                 "server-config", "server-config-sha256", "openvpn-binary"):
        server.add_argument("--" + name, required=True)
    server.add_argument("--port", type=int, required=True)
    a = parser.parse_args()
    try:
        if a.mode == "verify-peer":
            return 0 if verify_peer(a.inventory, a.generation, a.revoked, a.depth, os.environ) else 1
        if not private_ip(a.bind) or not 1024 <= a.port <= 65535:
            raise Invalid("invalid private listen address")
        profile = DaemonProfile(a.server_config, a.server_config_sha256, a.openvpn_binary,
                                a.inventory, a.generation, a.revoked, a.management)
        control = Control(a.inventory, a.generation, a.revoked, a.management, profile)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(a.cert, a.key)
        tls.load_verify_locations(cafile=a.ca)
        tls.verify_mode = ssl.CERT_REQUIRED
        with PrivateServer((a.bind, a.port), Request) as daemon:
            daemon.tls, daemon.control = tls, control
            daemon.serve_forever()
    except (ValueError, OSError, RecursionError):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
