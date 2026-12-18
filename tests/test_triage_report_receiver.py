"""Receiver security regressions: synthetic reports and mocked Wazuh transport only."""

import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone

import pytest

from app.config import settings
from app.models import AuditLog, ResponseAction
from tests.test_triage_artifacts import (
    AGENT,
    _artifact_path,
    _begin,
    _dispatches,
    _read,
    _report,
    client,  # noqa: F401 -- pytest fixture
    triage_context,  # noqa: F401 -- pytest fixture
)

RECEIVER = "https://testserver/api/v1/internal/triage-report"
KEY = bytes(range(32))  # public synthetic fixture, never a valid lab secret
SIGNATURE = "X-SIEM-Triage-Signature"


def _raw(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


def _signature(raw, *, agent=AGENT, key=KEY):
    message = b"siem-triage-report-v1\0" + agent.encode("ascii") + b"\0" + raw
    return "v1=" + hmac.new(key, message, hashlib.sha256).hexdigest()


def _send(client, raw, *, signature=None, media="application/json", signed=True):
    headers = {"Content-Type": media}
    if signed:
        headers[SIGNATURE] = signature or _signature(raw)
    return client.post(RECEIVER, content=raw, headers=headers)


@pytest.fixture
def receiver(monkeypatch):
    monkeypatch.setattr(settings, "triage_report_receiver_agent_id", AGENT)
    monkeypatch.setattr(settings, "triage_report_receiver_key", KEY.hex())


def test_receiver_accepts_exact_bytes_only_once_and_projects_to_ui(
    client, db_session, wazuh_mock, triage_context, receiver,
):
    incident, root, _ = triage_context
    _, attempt, nonce = _begin(client, db_session, wazuh_mock, incident)
    report = _report(incident, nonce)
    raw = _raw(report)
    _artifact_path(root, nonce).write_bytes(raw)
    assert _read(client, incident, attempt)["state"] == "awaiting", "receiver mode must not fall back to the spool"

    audit_before = db_session.query(AuditLog).count()
    first = _send(client, raw)
    assert first.status_code == 204, first.text
    assert not first.content
    assert _send(client, raw).status_code == 204
    # Identical parsed JSON but different signed bytes is still a different delivery.
    assert _send(client, raw + b"\n").status_code == 409
    view = _read(client, incident, attempt)
    assert view["state"] == "collected"
    assert {artifact["kind"]: artifact["data"] for artifact in view["artifacts"]} == report["artifacts"]
    assert _read(client, incident, attempt) == view
    assert db_session.query(AuditLog).count() == audit_before + 1
    assert len(_dispatches(wazuh_mock)) == 1


@pytest.mark.parametrize("variant", [
    "no_signature", "wrong_key", "tampered", "wrong_signing_agent", "wrong_body_agent",
    "wrong_incident", "wrong_nonce", "wrong_distribution", "journal_message", "duplicate_key",
    "oversize", "wrong_media",
])
def test_receiver_rejects_invalid_inputs_without_replacing_attempt(
    client, db_session, wazuh_mock, triage_context, receiver, variant,
):
    incident, _, _ = triage_context
    _, attempt, nonce = _begin(client, db_session, wazuh_mock, incident)
    report = _report(incident, nonce)
    original = _raw(report)
    kwargs = {}
    if variant == "no_signature":
        kwargs["signed"] = False
    elif variant == "wrong_key":
        kwargs["signature"] = _signature(original, key=b"x" * 32)
    elif variant == "wrong_signing_agent":
        kwargs["signature"] = _signature(original, agent="072")
    elif variant == "tampered":
        kwargs["signature"] = _signature(original)
    elif variant == "wrong_body_agent":
        report["agent_id"] = "072"
    elif variant == "wrong_incident":
        report["incident_id"] += 1
    elif variant == "wrong_nonce":
        report["request_id"] = "0" * 32
    elif variant == "wrong_distribution":
        report["artifacts"]["os_summary"]["distribution"] = "debian"
    elif variant == "journal_message":
        report["artifacts"]["event_metadata"][0]["MESSAGE"] = "synthetic-do-not-publish"
    elif variant == "wrong_media":
        kwargs["media"] = "text/plain"
    raw = _raw(report)
    if variant == "tampered":
        raw += b"\n"
    elif variant == "duplicate_key":
        raw = raw.replace(b'"errors":[]', b'"errors":[],"errors":[]')
        assert raw.count(b'"errors"') == 2
    elif variant == "oversize":
        raw += b" " * (16385 - len(raw))

    before = db_session.query(AuditLog).count()
    rejected = _send(client, raw, **kwargs)
    assert 400 <= rejected.status_code < 500, rejected.text
    assert "synthetic-do-not-publish" not in rejected.text
    assert db_session.query(AuditLog).count() == before
    assert _read(client, incident, attempt)["state"] == "awaiting"
    assert _send(client, original).status_code == 204
    assert _read(client, incident, attempt)["state"] == "collected"
    assert len(_dispatches(wazuh_mock)) == 1


@pytest.mark.parametrize("variant", ["dispatching", "expired", "changed_registration"])
def test_receiver_rejects_signed_report_outside_approved_frozen_attempt(
    client, db_session, monkeypatch, wazuh_mock, triage_context, receiver, variant,
):
    incident, _, _ = triage_context
    _, attempt, nonce = _begin(client, db_session, wazuh_mock, incident)
    row = db_session.get(ResponseAction, attempt, populate_existing=True)
    meta = dict(row.metadata_json)
    report = _report(incident, nonce)
    if variant == "dispatching":
        row.metadata_json = {**meta, "state": "dispatching"}
    elif variant == "expired":
        started = datetime.now(timezone.utc) - timedelta(seconds=125)
        row.metadata_json = {**meta, "started_at": started.isoformat()}
        timestamp = (started + timedelta(seconds=10)).isoformat().replace("+00:00", "Z")
        report["collected_at"] = report["artifacts"]["event_metadata"][0]["occurred_at"] = timestamp
    else:
        targets = json.loads(settings.triage_allowed_targets)
        for target in targets.values():
            target["registered_at"] = "2026-01-03T00:00:00Z"
        monkeypatch.setattr(settings, "triage_allowed_targets", json.dumps(targets))
    db_session.commit()
    audit_before = db_session.query(AuditLog).count()
    rejected = _send(client, _raw(report))
    assert 400 <= rejected.status_code < 500, rejected.text
    if variant == "dispatching":
        assert rejected.status_code == 409
    assert db_session.query(AuditLog).count() == audit_before
    db_session.refresh(row)
    assert "report" not in row.metadata_json["triage"]
    assert len(_dispatches(wazuh_mock)) == 1


def test_receiver_disabled_keeps_spool_mode_explicit(
    client, db_session, wazuh_mock, triage_context,
):
    incident, root, _ = triage_context
    _, attempt, nonce = _begin(client, db_session, wazuh_mock, incident)
    raw = _raw(_report(incident, nonce))
    rejected = _send(client, raw)
    assert 400 <= rejected.status_code < 500, rejected.text
    assert _read(client, incident, attempt)["state"] == "awaiting"
    _artifact_path(root, nonce).write_bytes(raw)
    assert _read(client, incident, attempt)["state"] == "collected"


def test_receiver_serializes_same_nonce_race(
    client, db_session, wazuh_mock, triage_context, receiver,
):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    incident, _, _ = triage_context
    _, attempt, nonce = _begin(client, db_session, wazuh_mock, incident)
    raw = _raw(_report(incident, nonce))
    ready = Barrier(2)

    def submit():
        ready.wait(timeout=3)
        return _send(client, raw).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        retries = [pool.submit(submit) for _ in range(2)]
        assert [reply.result(timeout=10) for reply in retries] == [204, 204]
    audit = db_session.query(AuditLog).filter_by(incident_id=incident, event_type="triage_report_finalized")
    assert audit.one().details["transport"] == "https_hmac_v1"
    assert _read(client, incident, attempt)["state"] == "collected"
    assert len(_dispatches(wazuh_mock)) == 1


def test_receiver_never_trusts_a_forwarded_tls_header(
    client, db_session, wazuh_mock, triage_context, receiver,
):
    incident, _, _ = triage_context
    _, attempt, nonce = _begin(client, db_session, wazuh_mock, incident)
    raw = _raw(_report(incident, nonce))
    reply = client.post(RECEIVER.replace("https:", "http:"), content=raw, headers={
        "Content-Type": "application/json",
        "X-Forwarded-Proto": "https", SIGNATURE: _signature(raw),
    })
    assert reply.status_code == 404
    assert _read(client, incident, attempt)["state"] == "awaiting"
    assert _send(client, raw).status_code == 204


def test_complete_legacy_mount_result_survives_receiver_enablement(
    client, db_session, monkeypatch, wazuh_mock, triage_context,
):
    incident, root, _ = triage_context
    _, attempt, nonce = _begin(client, db_session, wazuh_mock, incident)
    raw = _raw(_report(incident, nonce))
    _artifact_path(root, nonce).write_bytes(raw)
    saved = _read(client, incident, attempt)
    assert saved["state"] == "collected"
    monkeypatch.setattr(settings, "triage_report_receiver_agent_id", AGENT)
    monkeypatch.setattr(settings, "triage_report_receiver_key", KEY.hex())
    assert _send(client, raw).status_code == 404
    assert _read(client, incident, attempt) == saved
