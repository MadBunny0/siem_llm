#!/usr/bin/python3
"""Deliver only an allowlisted Linux triage report to one TLS endpoint."""
import fcntl
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import ssl
import stat
import sys
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

ROOT = "/var/lib/siem-triage/out"
CONFIG = "/etc/siem-triage/report-return.json"
CA = "/etc/siem-triage/lab-ca.pem"
KEY = "/etc/siem-triage/agent-report.key"
LAB_NETS = tuple(ipaddress.IPv4Network(net) for net in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
LIMIT = 16384
UTC = timezone.utc
UNITS = {"systemd-journald.service", "cron.service", "wazuh-agent.service"}
SECTIONS = {"os_summary", "event_channels", "event_metadata", "service_state"}
STATES = {"active", "inactive", "failed", "activating", "deactivating", "reloading", "not_found"}
DOMAIN = b"siem-triage-report-v1\0"
CAP = 65536
BATCH = 8
MAX_ATTEMPTS = 4
STATE = ".return-state.json"
STATE_LIMIT = 131072


def require(value):
    if not value:
        raise ValueError("invalid configured source")


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value, flags=re.ASCII) is not None


def integer(value, lo, hi):
    return type(value) is int and lo <= value <= hi


def exact(value, *keys):
    require(type(value) is dict and value.keys() == set(keys))


def unique(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value)
        value[key] = item
    return value


def no_constant(_):
    raise ValueError("not JSON")


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=no_constant)


def utc(value):
    require(matches(value, r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)"))
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def directory(path):
    pieces = path.split("/")
    require(pieces[0] == "" and all(p and p not in {".", ".."} for p in pieces[1:]))
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in pieces:
            if part:
                nxt = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = nxt
            info = os.fstat(fd)
            require(info.st_uid == 0 and not info.st_mode & 0o022)
        return fd
    except BaseException:
        os.close(fd)
        raise


def file_bytes(dir_fd, name, limit, *, private=False):
    require(name and name not in {".", ".."} and "/" not in name)
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
                not info.st_mode & 0o022 and 0 < info.st_size <= limit and
                (not private or stat.S_IMODE(info.st_mode) == 0o600))
        body = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        require(len(body) == info.st_size and info.st_mtime_ns == after.st_mtime_ns
                and info.st_ctime_ns == after.st_ctime_ns)
        return body, info.st_mtime


def configured_file(path, limit, private=False):
    require(isinstance(path, str) and path.startswith("/") and path.count("/") >= 2)
    parent, name = path.rsplit("/", 1)
    fd = directory(parent)
    try:
        return file_bytes(fd, name, limit, private=private)[0]
    finally:
        os.close(fd)


def endpoint(url):
    require(matches(url, r"https://[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?::[1-9][0-9]{0,4})?/api/v1/internal/triage-report"))
    parts = urlsplit(url)
    address = ipaddress.IPv4Address(parts.hostname)
    require(any(address in net for net in LAB_NETS))
    return str(address), parts.port or 443, parts.path


def config():
    cfg = decode(configured_file(CONFIG, 2048, private=True))
    exact(cfg, "agent_id", "endpoint", "ca_file", "key_file")
    agent = cfg["agent_id"]
    require(matches(agent, r"[0-9]{3,8}") and int(agent) > 0)
    target = endpoint(cfg["endpoint"])
    require(cfg["key_file"] == KEY and cfg["ca_file"] == CA)
    rawkey = configured_file(KEY, 65, private=True).decode("ascii")
    require(matches(rawkey, r"[0-9a-f]{64}\n?") and rawkey.strip() != "0" * 64)
    ca = configured_file(CA, 65536).decode("ascii")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=ca)
    return agent, target, bytes.fromhex(rawkey), context


def enum(value, options):
    return type(value) is str and value in options


def validate(raw, nonce, agent, now):
    report = decode(raw)
    exact(report, "schema", "request_id", "incident_id", "agent_id", "collected_at", "artifacts", "errors")
    require(report["schema"] == "siem-triage-linux-v1" and report["request_id"] == nonce and
            report["agent_id"] == agent and integer(report["incident_id"], 1, 2**31 - 1))
    collected = utc(report["collected_at"])
    require(now - timedelta(seconds=120) < collected <= now + timedelta(seconds=5))
    artifacts, errors = report["artifacts"], report["errors"]
    require(type(artifacts) is dict and artifacts.keys() <= SECTIONS and
            type(errors) is list and len(errors) <= len(SECTIONS) and
            all(enum(e, SECTIONS) for e in errors) and
            len(set(errors)) == len(errors) and set(errors) == SECTIONS - artifacts.keys())
    if "os_summary" in artifacts:
        item = artifacts["os_summary"]
        exact(item, "distribution", "release", "kernel", "architecture")
        require(matches(item["distribution"], r"[a-z0-9][a-z0-9._-]{0,31}") and
                (item["release"] is None or matches(item["release"], r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}")) and
                matches(item["kernel"], r"[A-Za-z0-9][A-Za-z0-9._+-]{0,95}") and
                enum(item["architecture"], {"x86_64", "aarch64", "i686", "armv7l"}))
    events = []
    if "event_metadata" in artifacts:
        events = artifacts["event_metadata"]
        require(type(events) is list and len(events) <= 16 and "event_channels" in artifacts)
        for item in events:
            exact(item, "channel", "source", "event_id", "occurred_at", "priority")
            require(item["channel"] == "system_journal" and enum(item["source"], UNITS) and
                    (item["event_id"] is None or matches(item["event_id"], r"[0-9a-f]{32}")) and
                    collected - timedelta(minutes=30) <= utc(item["occurred_at"]) <= collected and
                    integer(item["priority"], 0, 7))
    if "event_channels" in artifacts:
        channels = artifacts["event_channels"]
        require(type(channels) is list and len(channels) == 1)
        item = channels[0]
        exact(item, "channel", "available", "sample_count")
        require(item["channel"] == "system_journal" and type(item["available"]) is bool and
                item["available"] == ("event_metadata" in artifacts) and
                integer(item["sample_count"], 0, 16) and item["sample_count"] == len(events))
    if "service_state" in artifacts:
        states = artifacts["service_state"]
        require(type(states) is list and len(states) == len(UNITS))
        for item in states:
            exact(item, "service", "state")
            require(enum(item["service"], UNITS) and enum(item["state"], STATES))
        require({item["service"] for item in states} == UNITS)
    return collected


def signature(key, agent, raw):
    return "v1=" + hmac.new(key, DOMAIN + agent.encode("ascii") + b"\0" + raw, hashlib.sha256).hexdigest()


def send(target, context, key, agent, raw):
    host, port, path = target
    conn = http.client.HTTPSConnection(host, port=port, context=context, timeout=2)
    try:
        conn.request("POST", path, body=raw, headers={
            "Content-Type": "application/json",
            "X-SIEM-Triage-Signature": signature(key, agent, raw),
        })
        return conn.getresponse().status  # Never parse or log the response body.
    finally:
        conn.close()


def read_state(fd, now):
    try:
        raw, _ = file_bytes(fd, STATE, STATE_LIMIT, private=True)
    except FileNotFoundError:
        return {}
    data = decode(raw)
    require(type(data) is dict and len(data) <= 2048)
    cleaned = {}
    for nonce, info in data.items():
        require(matches(nonce, r"[0-9a-f]{32}") and type(info) is list and len(info) == 3)
        expires, attempts, terminal = info
        require(integer(expires, 1, 2**63 - 1) and integer(attempts, 1, MAX_ATTEMPTS)
                and type(terminal) is bool)
        if now < expires:
            cleaned[nonce] = info
    return cleaned


def store_state(fd, state):
    raw = json.dumps(state, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    require(len(raw) <= STATE_LIMIT and len(state) <= 2048)
    name = ".return-state-" + secrets.token_hex(16)
    f = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600, dir_fd=fd)
    staged = True
    try:
        with os.fdopen(f, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, STATE, src_dir_fd=fd, dst_dir_fd=fd)
        staged = False
        os.fsync(fd)
    finally:
        if staged:
            os.unlink(name, dir_fd=fd)


def deliver_spool(fd, agent, target, key, context):
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return 0
    now = datetime.now(UTC).timestamp()
    state = read_state(fd, now)
    candidates = []
    with os.scandir(fd) as entries:
        for i, item in enumerate(entries):
            require(i < CAP)
            if not matches(item.name, r"[0-9a-f]{32}\.json"):
                continue
            nonce = item.name[:-5]
            previous = state.get(nonce)
            if previous and (previous[1] >= MAX_ATTEMPTS or previous[2]):
                continue
            try:
                info = item.stat(follow_symlinks=False)
                if stat.S_ISREG(info.st_mode) and now - 120 < info.st_mtime <= now + 5:
                    candidates.append((info.st_mtime, item.name))
            except OSError:
                continue
    accepted, deferred, rejected, attempts = 0, 0, 0, 0
    for _, name in sorted(candidates):
        if attempts >= BATCH:
            break
        nonce = name[:-5]
        try:
            raw, _ = file_bytes(fd, name, LIMIT)
            collected = validate(raw, nonce, agent, datetime.now(UTC))
        except (ValueError, OSError, OverflowError, RecursionError):
            rejected += 1
            continue
        current = state.get(nonce, (0, 0, False))
        expires = int(collected.timestamp()) + 120
        if expires <= datetime.now(UTC).timestamp() or (current[0] and current[0] != expires):
            continue
        # Charge the attempt durably before the network call, including if we crash.
        state[nonce] = [expires, current[1] + 1, False]
        store_state(fd, state)
        attempts += 1
        try:
            status = send(target, context, key, agent, raw)
        except (OSError, http.client.HTTPException):
            deferred += 1
            continue
        if status == 409:
            deferred += 1
            continue
        state[nonce][2] = True
        store_state(fd, state)
        if status == 204:
            accepted += 1
        else:
            rejected += 1
    if accepted or deferred or rejected:
        print(f"triage return: accepted={accepted} deferred={deferred} rejected={rejected}")
    return 0


def main():
    require(len(sys.argv) == 1 and os.geteuid() == 0)
    agent, target, key, context = config()
    fd = directory(ROOT)
    try:
        return deliver_spool(fd, agent, target, key, context)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, OverflowError, RecursionError):
        print("triage return: local configuration or spool rejected", file=sys.stderr)
        sys.exit(1)
