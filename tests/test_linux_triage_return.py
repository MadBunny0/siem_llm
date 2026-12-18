import contextlib
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "wazuh" / "triage-return" / "siem-triage-send.py"
if not SOURCE.exists():
    SOURCE = HERE / "siem-triage-send.py"
SPEC = importlib.util.spec_from_file_location("sender", SOURCE)
SENDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SENDER)
NONCE = "a" * 32
KEY = bytes(range(32))
AGENT = "017"


def report(nonce=NONCE, age=1, agent=AGENT):
    now = datetime.now(timezone.utc) - timedelta(seconds=age)
    return {
        "schema": "siem-triage-linux-v1", "incident_id": 7, "request_id": nonce,
        "agent_id": agent, "collected_at": now.isoformat(),
        "artifacts": {
            "event_channels": [{"channel": "system_journal", "available": False, "sample_count": 0}],
            "os_summary": {"distribution": "kali", "release": None, "architecture": "x86_64", "kernel": "6.12.1"},
        },
        "errors": ["event_metadata", "service_state"],
    }


class SenderTest(unittest.TestCase):
    def test_invalid_report_fails_closed(self):
        now = datetime.now(timezone.utc)
        SENDER.validate(json.dumps(report()).encode(), NONCE, AGENT, now)
        invalid = [report(age=121), report(agent="001"), report(nonce="b"*32)]
        bad = report()
        bad["artifacts"]["event_channels"][0]["message"] = "NEVER SIGN"
        invalid.append(bad)
        for obj in invalid:
            with self.assertRaises(ValueError):
                SENDER.validate(json.dumps(obj).encode(), NONCE, AGENT, now)
        duplicate = json.dumps(report()).replace('"incident_id": 7', '"incident_id": 7, "incident_id": 9')
        with self.assertRaises(ValueError):
            SENDER.validate(duplicate.encode(), NONCE, AGENT, now)

    def test_only_configured_exact_https_path(self):
        route = "/api/v1/internal/triage-report"
        self.assertEqual(SENDER.endpoint("https://127.0.0.1:8443"+route), ("127.0.0.1",8443,route))
        for url in ("http://localhost"+route, "https://127.0.0.1"+route+"?x",
                    "https://user@localhost"+route, "https://127.0.0.1"+route+"#x",
                    "https://127.0.0.1/api/internal/triage-report", "https://8.8.8.8"+route, "https://localhost"+route, "https://127.0.0.1:0"+route):
            with self.assertRaises(ValueError):
                SENDER.endpoint(url)

    def test_durable_409_limit_and_permanent_other_status(self):
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stdout(io.StringIO()):
            root = Path(temp)
            original = json.dumps(report()).encode()
            (root / (NONCE+".json")).write_bytes(original)
            second = "b"*32
            (root / (second+".json")).write_bytes(json.dumps(report(second)).encode())
            third = "c"*32
            (root / (third+".json")).write_bytes(json.dumps(report(third)).encode())
            observed = []
            real_file_bytes = SENDER.file_bytes
            real_fstat = os.fstat
            # VM/container user namespaces may not map fixture file owners to UID 0.
            class Owner:
                def __init__(self, item):
                    self.item = item
                def __getattr__(self, name):
                    return 0 if name == "st_uid" else getattr(self.item, name)
            def check_file(*args, **kwargs):
                with patch.object(os, "fstat", side_effect=lambda fd: Owner(real_fstat(fd))):
                    return real_file_bytes(*args, **kwargs)
            def send(*args):
                data = json.loads(args[-1])
                state = json.loads((root / SENDER.STATE).read_bytes())
                self.assertIn(data["request_id"], state)
                observed.append(data["request_id"])
                return {NONCE: 409, second: 403, third: 204}[data["request_id"]]
            with patch.object(SENDER, "file_bytes", side_effect=check_file), patch.object(SENDER, "send", side_effect=send):
                for _ in range(6):
                    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        self.assertEqual(SENDER.deliver_spool(fd, AGENT, None, KEY, None), 0)
                    finally:
                        os.close(fd)
            self.assertEqual(observed.count(NONCE), 4)
            self.assertEqual(observed.count(second), 1)
            self.assertEqual(observed.count(third), 1)
            self.assertEqual((root / (NONCE+".json")).read_bytes(), original)

    def test_tls_exact_bytes_and_no_redirect(self):
        raw = json.dumps(report(), indent=2).encode()
        seen = []
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                got = self.rfile.read(int(self.headers["Content-Length"]))
                seen.append((self.path, self.headers.get("X-SIEM-Triage-Signature"), got))
                self.send_response(302)
                self.send_header("Location","https://127.0.0.1:1/not-followed")
                self.end_headers()
            def log_message(self, *_):
                pass
        with tempfile.TemporaryDirectory() as temp:
            ca = Path(temp) / "cert.pem"
            key = Path(temp) / "key.pem"
            subprocess.run(
                ["/usr/bin/openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                 "-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1",
                 "-keyout",str(key),"-out",str(ca)], check=True, capture_output=True, timeout=12)
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(ca,key)
            client_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            client_context.load_verify_locations(cafile=ca)
            with HTTPServer(("127.0.0.1",0),Handler) as server:
                server.socket = server_context.wrap_socket(server.socket,server_side=True)
                thread = Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    route = "/api/v1/internal/triage-report"
                    target = SENDER.endpoint(f"https://127.0.0.1:{server.server_port}"+route)
                    self.assertEqual(SENDER.send(target,client_context,KEY,AGENT,raw),302)
                finally:
                    server.shutdown()
                    thread.join()
        expected = "v1="+hmac.new(KEY,b"siem-triage-report-v1\0"+AGENT.encode()+b"\0"+raw,hashlib.sha256).hexdigest()
        self.assertEqual(seen,[(route,expected,raw)])


if __name__ == "__main__":
    unittest.main()
