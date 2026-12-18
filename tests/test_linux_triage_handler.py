import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
HANDLER = HERE.parent / "wazuh" / "ar" / "siem-triage-linux.py"
if not HANDLER.is_file():
    HANDLER = HERE / "siem-triage-linux.py"
NONCE = "a" * 32
WRAPPER = r"""
import datetime as dt
import importlib.util
import json
import os
import sys
import types
spec = importlib.util.spec_from_file_location("collector", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
out, variant = sys.argv[2:4]
mod.trusted_dir = lambda: os.open(out, os.O_DIRECTORY|os.O_RDONLY)
mod.OS_RELEASE = os.path.join(out, "fixture-release")
fixture_stat = os.stat(mod.OS_RELEASE)
real_fstat = os.fstat
def fixture_fstat(fd):
    result = real_fstat(fd)
    if (result.st_dev, result.st_ino) == (fixture_stat.st_dev, fixture_stat.st_ino):
        return types.SimpleNamespace(st_mode=result.st_mode, st_uid=0)
    return result
mod.os.fstat = fixture_fstat
mod.os.uname = lambda: types.SimpleNamespace(sysname="Linux",release="6.12.1-kali-amd64",machine="x86_64")
def fixture_command(argv, limit):
    if argv == ("/usr/bin/journalctl","--system","--no-pager","--disk-usage"):
        assert limit == 512
        return (b"Archived and active journals take up 0B in the file system.\n"
                if variant == "journal_empty" else
                b"Archived and active journals take up 7.5M in the file system.\n")
    if argv[0] == "/usr/bin/journalctl":
        assert variant != "journal_empty", "data query must not follow an unavailable journal"
        assert limit == 16384
        assert "--system" in argv and "--lines=16" in argv
        assert "--output-fields=MESSAGE_ID,PRIORITY,_SYSTEMD_UNIT,__REALTIME_TIMESTAMP" in argv
        if variant == "journal_fail":
            raise TimeoutError
        now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=30)
        raw = {"_SYSTEMD_UNIT":"cron.service","__REALTIME_TIMESTAMP":str(int(now.timestamp()*1000000)),
               "PRIORITY":"5","MESSAGE_ID":"b"*32, "MESSAGE":"NEVER_COPY_PRIVATE_UNSTRUCTURED"}
        dup = dict(raw, _SYSTEMD_UNIT="not-allowed.service")
        stale = dict(raw, __REALTIME_TIMESTAMP="1")
        return b"\n".join(json.dumps(row).encode() for row in [raw,dup,stale])
    assert argv[:6] == ("/usr/bin/systemctl","--no-pager","show","--property=LoadState","--property=ActiveState","--")
    assert argv[-1] in mod.UNITS and limit == 512
    if argv[-1] == "wazuh-agent.service":
        return b"LoadState=not-found\nActiveState=inactive\n"
    return b"LoadState=loaded\nActiveState=active\n"
mod.run = fixture_command
sys.argv = [sys.argv[1]]
raise SystemExit(mod.main())
"""


class HandlerCLI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)
        (self.out / "fixture-release").write_text('ID=kali\nNAME="Private unrelated text"\n')
        self.dest = self.out / (NONCE + ".json")

    def execute(self, data=None, variant="ok"):
        request = {"command":"add","parameters":{"extra_args":["collect","11",NONCE,"012"]}}
        if data is None:
            data = json.dumps(request).encode() + b"\n"
        return subprocess.run([sys.executable, "-c", WRAPPER, str(HANDLER), str(self.out), variant],
                              input=data, capture_output=True, timeout=10)

    def test_cli_projection_and_no_overwrite(self):
        run = self.execute()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, b"")
        raw = self.dest.read_bytes()
        report = json.loads(raw)
        self.assertEqual(report["schema"], "siem-triage-linux-v1")
        self.assertEqual(report["incident_id"], 11)
        self.assertEqual(report["artifacts"]["os_summary"], {
            "distribution": "kali", "release": None, "kernel": "6.12.1-kali-amd64", "architecture": "x86_64"})
        self.assertNotIn(b"Private", raw)
        self.assertNotIn(b"NEVER_COPY", raw)
        self.assertEqual(report["artifacts"]["event_channels"], [{"channel":"system_journal","available":True,"sample_count":1}])
        self.assertEqual(report["artifacts"]["event_metadata"][0]["source"], "cron.service")
        self.assertEqual(self.dest.stat().st_nlink, 1)
        self.assertEqual(self.execute().returncode, 1)
        self.assertEqual(self.dest.read_bytes(), raw)
        self.assertFalse(list(self.out.glob(".triage-*")))

    def test_symlink_never_overwritten(self):
        target = self.out / "untouched"
        target.write_bytes(b"original")
        self.dest.symlink_to(target)
        self.assertEqual(self.execute().returncode, 1)
        self.assertEqual(target.read_bytes(), b"original")

    def test_malformed_duplicate_extra_args_refused(self):
        for data in [b"x"*9000, b'{"command":"add","command":"add"}\n',
                     b'{"command":"delete","parameters":{}}\n',
                     b'{"command":"add","parameters":{"arguments":[],"extra_args":[]}}\n',
                     b'{"command":"add","parameters":{"arguments":["collect","11","../anywhere","012"]}}\n']:
            self.assertEqual(self.execute(data).returncode, 1)
        self.assertFalse(self.dest.exists())

    def test_zero_journal_usage_is_unavailable(self):
        result = self.execute(variant="journal_empty")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(self.dest.read_bytes())
        self.assertEqual(report["artifacts"]["event_channels"], [{"channel":"system_journal","available":False,"sample_count":0}])
        self.assertIn("event_metadata", report["errors"])

    def test_journal_unavailable_is_not_empty_success(self):
        result = self.execute(variant="journal_fail")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(self.dest.read_bytes())
        self.assertIn("event_metadata", report["errors"])
        self.assertNotIn("event_metadata", report["artifacts"])
        self.assertEqual(report["artifacts"]["event_channels"], [{"channel":"system_journal","available":False,"sample_count":0}])
        self.assertEqual(report["artifacts"]["service_state"][-1]["state"], "not_found")


if __name__ == "__main__":
    unittest.main()
