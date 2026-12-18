#!/usr/bin/python3
"""Fixed local Linux metadata profile. No shell, transport, or event messages."""
import ctypes
import json
import os
import re
import secrets
import selectors
import stat
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone

OUT = "/var/lib/siem-triage/out"
OS_RELEASE = "/usr/lib/os-release"
UNITS = ("systemd-journald.service", "cron.service", "wazuh-agent.service")
STATES = {"active", "inactive", "failed", "activating", "deactivating", "reloading"}
CHANNEL = "system_journal"
UTC = timezone.utc
LIMIT = 16
WINDOW = timedelta(minutes=30)
ENV = {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin",
       "SYSTEMD_PAGER": "cat", "SYSTEMD_COLORS": "0"}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def stamp(value):
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def read_capped(fileobj, limit, deadline, line=False):
    data = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(fileobj, selectors.EVENT_READ)
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not selector.select(left):
                raise TimeoutError
            chunk = os.read(fileobj.fileno(), min(4096, limit + 1 - len(data)))
            if not chunk:
                return bytes(data)
            data.extend(chunk)
            if line and b"\n" in data:
                data = data.partition(b"\n")[0]
                if len(data) <= limit:
                    return bytes(data)
            if len(data) > limit:
                raise ValueError("size limit")


def run(argv, limit):
    deadline = time.monotonic() + 5
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=ENV, cwd="/") as proc:
        try:
            output = read_capped(proc.stdout, limit, deadline)
            if proc.wait(timeout=max(0, deadline - time.monotonic())):
                raise ValueError("metadata source unavailable")
            return output
        finally:
            if proc.poll() is None:
                proc.kill()


def request(raw):
    envelope = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(envelope, dict) or envelope.get("command") not in ("add", "enable"):
        raise ValueError("invalid envelope")
    params = envelope.get("parameters")
    if not isinstance(params, dict):
        raise ValueError("invalid parameters")
    keys = params.keys() & {"extra_args", "arguments"}
    if len(keys) != 1:
        raise ValueError("ambiguous arguments")
    args = params[next(iter(keys))]
    if not isinstance(args, list) or len(args) != 4 or any(type(i) is not str for i in args):
        raise ValueError("invalid arguments")
    cmd, incident, nonce, agent = args
    if (cmd != "collect" or not re.fullmatch(r"[1-9][0-9]{0,9}", incident)
            or int(incident) > 2**31 - 1 or not re.fullmatch(r"[0-9a-f]{32}", nonce)
            or not re.fullmatch(r"[0-9]{3,8}", agent) or int(agent) == 0):
        raise ValueError("invalid request")
    return int(incident), nonce, agent


def os_metadata():
    fd = os.open(OS_RELEASE, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("unsafe os-release")
        raw = stream.read(8193)
    if len(raw) > 8192:
        raise ValueError("os-release size")
    data = {}
    for row in raw.decode().splitlines():
        key, sep, value = row.partition("=")
        if sep and key in ("ID", "VERSION_ID"):
            if key in data:
                raise ValueError("ambiguous os-release")
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            data[key] = value
    machine = os.uname()
    distro, release = data.get("ID", ""), data.get("VERSION_ID")
    if (not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,31}", distro)
            or (release is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}", release))
            or machine.sysname != "Linux" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,95}", machine.release)
            or machine.machine not in ("x86_64", "aarch64", "i686", "armv7l")):
        raise ValueError("unsupported OS metadata")
    return {"distribution": distro, "release": release, "kernel": machine.release,
            "architecture": machine.machine}


def events(now):
    usage = run(("/usr/bin/journalctl", "--system", "--no-pager", "--disk-usage"), 512)
    if not re.fullmatch(rb"Archived and active journals take up [1-9][0-9]*(?:\.[0-9]+)?[BKMGTPE] in the file system\.\n?", usage):
        raise ValueError("system journal unavailable")
    since = now - WINDOW
    def journal_stamp(t):
        return t.strftime("%Y-%m-%d %H:%M:%S.%f UTC")
    raw = run(("/usr/bin/journalctl", "--system", "--quiet", "--no-pager", "--output=json",
               "--output-fields=MESSAGE_ID,PRIORITY,_SYSTEMD_UNIT,__REALTIME_TIMESTAMP",
               "--lines=16", "--since=" + journal_stamp(since), "--until=" + journal_stamp(now),
               *("--unit=" + unit for unit in UNITS)), 16384)
    rows = raw.splitlines()
    if len(rows) > LIMIT:
        raise ValueError("journal count limit")
    result = []
    for row in rows:
        item = json.loads(row, object_pairs_hook=unique)
        if not isinstance(item, dict):
            raise ValueError("invalid journal row")
        source, micros, priority = (item.get(k) for k in ("_SYSTEMD_UNIT", "__REALTIME_TIMESTAMP", "PRIORITY"))
        if (source not in UNITS or not isinstance(micros, str) or not re.fullmatch(r"[0-9]{1,17}", micros)
                or not isinstance(priority, str) or not re.fullmatch(r"[0-7]", priority)):
            continue
        occurred = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=int(micros))
        if not since <= occurred <= now:
            continue
        event_id = item.get("MESSAGE_ID")
        if not isinstance(event_id, str) or not re.fullmatch(r"[0-9a-f]{32}", event_id):
            event_id = None
        result.append({"channel": CHANNEL, "source": source, "event_id": event_id,
                       "occurred_at": stamp(occurred), "priority": int(priority)})
    return result


def services():
    result = []
    for unit in UNITS:
        rows = run(("/usr/bin/systemctl", "--no-pager", "show", "--property=LoadState",
                    "--property=ActiveState", "--", unit), 512).decode().splitlines()
        if len(rows) != 2:
            raise ValueError("invalid service metadata")
        values = dict(line.split("=", 1) for line in rows)
        load, state = values.get("LoadState"), values.get("ActiveState")
        if load == "not-found":
            state = "not_found"
        elif load not in {"loaded", "masked"} or state not in STATES:
            raise ValueError("unsupported service state")
        result.append({"service": unit, "state": state})
    return result


def report(incident, nonce, agent):
    now = datetime.now(UTC)
    items, errors = {}, []
    try:
        items["event_metadata"] = events(now)
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        errors.append("event_metadata")
    items["event_channels"] = [{"channel": CHANNEL, "available": "event_metadata" in items,
                                "sample_count": len(items.get("event_metadata", ()))}]
    for key, collect in (("os_summary", os_metadata), ("service_state", services)):
        try:
            items[key] = collect()
        except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
            errors.append(key)
    return {"schema": "siem-triage-linux-v1", "incident_id": incident, "request_id": nonce,
            "agent_id": agent, "collected_at": stamp(now), "artifacts": items, "errors": errors}


def trusted_dir():
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in ("", *OUT.strip("/").split("/")):
            if part:
                child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("unsafe spool")
        return fd
    except BaseException:
        os.close(fd)
        raise


def publish(nonce, result):
    encoded = json.dumps(result, ensure_ascii=True, separators=(",", ":")).encode()
    if len(encoded) > 16384:
        raise ValueError("report size")
    directory = trusted_dir()
    tmp = ".triage-" + secrets.token_hex(16)
    staged = False
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o640, dir_fd=directory)
        staged = True
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        # RENAME_NOREPLACE: one atomic publication and never a two-link report.
        rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
        if rename is None:
            raise OSError("renameat2 unavailable")
        rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        rename.restype = ctypes.c_int
        if rename(directory, os.fsencode(tmp), directory, os.fsencode(nonce + ".json"), 1):
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        staged = False
        os.fsync(directory)
    finally:
        try:
            if staged:
                os.unlink(tmp, dir_fd=directory)
                os.fsync(directory)
        finally:
            os.close(directory)


def main():
    try:
        if len(sys.argv) != 1:
            raise ValueError("unexpected arguments")
        incident, nonce, agent = request(read_capped(sys.stdin.buffer, 8192, time.monotonic() + 5, line=True))
        publish(nonce, report(incident, nonce, agent))
    except (OSError, ValueError, OverflowError, RecursionError):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
