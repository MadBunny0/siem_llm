"""Operator-authorized Linux triage using synthetic reports and mocked transport."""

from datetime import datetime, timedelta, timezone
import json
import re

import pytest

from app.config import settings
from app.main import app
from app.models import Asset, AuditLog, Event, Incident, Playbook, ResponseAction, ResponsePlan, User
from app.services.auth import get_current_user
from tests.test_routes import API, client, prepare_response, submit_response  # noqa: F401

ACTION = "collect_evidence"
COMMAND = "!siem-triage-linux.py"
HOST = "synthetic-kali"
AGENT = "071"
REGISTERED = "2026-01-02T00:00:00Z"


@pytest.fixture
def triage_context(db_session, monkeypatch, tmp_path, wazuh_mock):
    asset = Asset(name=HOST, type="workstation", criticality="low")
    incident = Incident(title="Synthetic endpoint", description="Mocked metadata only", severity="low", asset=asset)
    incident.events.append(Event(
        timestamp=datetime.now(timezone.utc), source=HOST, event_type="synthetic_inventory",
        src_ip="192.0.2.10", raw_data={"agent": {"id": AGENT, "name": HOST}},
    ))
    db_session.add_all([incident, Playbook(
        name=ACTION, description="Synthetic read-only triage", trigger_conditions={},
        allowed_actions=[ACTION], steps=[{"action": ACTION}],
    )])
    db_session.commit()
    root = tmp_path / "spool"
    root.mkdir(mode=0o700)
    (root / AGENT).mkdir(mode=0o700)
    agent = {
        "id": AGENT, "name": HOST, "status": "active",
        "os": {"platform": "kali"}, "dateAdd": REGISTERED,
    }
    wazuh_mock.agents.append(agent)
    monkeypatch.setattr(settings, "triage_report_root", str(root))
    monkeypatch.setattr(settings, "triage_allowed_targets", json.dumps({
        str(asset.id): {"asset_name": HOST, "agent_id": AGENT, "registered_at": REGISTERED, "platform": "kali"},
    }))
    return incident.id, root, agent


def _dispatches(mock):
    return [(path, data) for method, path, data in mock.requests
            if method == "PUT" and path.startswith("/active-response")]


def _prepare(client, incident_id):
    reply = prepare_response(client, incident_id, ACTION)
    assert reply.status_code == 200, reply.text
    return reply.json()


def _begin(client, db, mock, incident_id):
    plan = _prepare(client, incident_id)["plan"]
    assert plan is not None
    reply = submit_response(client, incident_id, plan)
    assert reply.status_code == 200, reply.text
    execution = reply.json()["execution"]
    assert execution.get("state") in {"manager_accepted", "awaiting"}
    assert execution.get("executed") is False
    attempt = db.query(ResponseAction).filter_by(incident_id=incident_id, action_type=ACTION).one()
    ((path, payload),) = _dispatches(mock)
    assert path == f"/active-response?agents_list={AGENT}"
    args = payload["arguments"]
    assert payload == {"command": COMMAND, "arguments": args}
    assert len(args) == 4 and args[:2] == ["collect", str(incident_id)] and args[3] == AGENT
    nonce = args[2]
    assert re.fullmatch(r"[a-f0-9]{32}", nonce)
    return plan, attempt.id, nonce


def _report(incident_id, nonce):
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "schema": "siem-triage-linux-v1",
        "request_id": nonce,
        "incident_id": incident_id,
        "agent_id": AGENT,
        "collected_at": now,
        "artifacts": {
            "os_summary": {
                "distribution": "kali", "release": "2026.1",
                "kernel": "6.12.0-kali-amd64", "architecture": "x86_64",
            },
            "event_channels": [
                {"channel": "system_journal", "available": True, "sample_count": 1},
            ],
            "event_metadata": [{
                "channel": "system_journal", "source": "systemd-journald.service",
                "event_id": "c" * 32, "occurred_at": now, "priority": 5,
            }],
            "service_state": [
                {"service": "systemd-journald.service", "state": "active"},
                {"service": "cron.service", "state": "inactive"},
                {"service": "wazuh-agent.service", "state": "not_found"},
            ],
        },
        "errors": [],
    }


def _artifact_path(root, nonce):
    return root / AGENT / f"{nonce}.json"


def _status_path(incident_id, attempt):
    return f"{API}/incidents/{incident_id}/triage/{attempt}"


def _read(client, incident_id, attempt):
    reply = client.get(_status_path(incident_id, attempt))
    assert reply.status_code == 200, reply.text
    result = reply.json()
    assert result["attempt_id"] == attempt
    assert "detail" in result and isinstance(result["artifacts"], list) and isinstance(result["errors"], list)
    return result


@pytest.mark.parametrize("partial", [False, True])
def test_manager_receipt_is_not_collection_and_spool_reconciles_once(
    client, db_session, wazuh_mock, triage_context, partial,
):
    incident, root, _ = triage_context
    plan, attempt, nonce = _begin(client, db_session, wazuh_mock, incident)
    requests_after_dispatch = list(wazuh_mock.requests)
    assert _read(client, incident, attempt)["state"] == "awaiting"
    report = _report(incident, nonce)
    if partial:
        report["artifacts"].pop("event_metadata")
        report["artifacts"]["event_channels"][0].update(available=False, sample_count=0)
        report["errors"] = ["event_metadata"]
    _artifact_path(root, nonce).write_text(json.dumps(report), encoding="utf-8")

    before = db_session.query(AuditLog).count()
    result = _read(client, incident, attempt)
    assert result["state"] == ("partial" if partial else "collected")
    data = {entry["kind"]: entry["data"] for entry in result["artifacts"]}
    assert data == report["artifacts"]
    assert all(isinstance(entry["label"], str) and entry["label"] for entry in result["artifacts"])
    assert result["errors"] == report["errors"]
    assert db_session.query(AuditLog).count() == before + 1

    assert _read(client, incident, attempt) == result
    assert db_session.query(AuditLog).count() == before + 1
    assert submit_response(client, incident, plan).status_code == 409
    assert len(_dispatches(wazuh_mock)) == 1
    assert wazuh_mock.requests == requests_after_dispatch
    assert db_session.query(ResponseAction).count() == 1

    assert client.post(f"{API}/incidents/{incident}/reset-actions").status_code == 200
    assert len(_dispatches(wazuh_mock)) == 1
    assert _artifact_path(root, nonce).is_file()


@pytest.mark.parametrize("variant", [
    "wrong_nonce", "wrong_incident", "wrong_agent", "unexpected_field", "unknown_partial_group",
    "oversize", "symlink", "symlinked_agent_dir", "invalid_channel", "invalid_service",
    "duplicate_key", "message", "stale_event", "bad_priority", "invalid_source", "wrong_distribution",
])
def test_invalid_spool_does_not_release_artifacts_or_send_again(
    client, db_session, wazuh_mock, triage_context, tmp_path, variant,
):
    incident, root, _ = triage_context
    _, attempt, nonce = _begin(client, db_session, wazuh_mock, incident)
    report = _report(incident, nonce)
    if variant == "wrong_nonce":
        report["request_id"] = "0" * 32
    elif variant == "wrong_incident":
        report["incident_id"] = incident + 1
    elif variant == "wrong_agent":
        report["agent_id"] = "072"
    elif variant == "unexpected_field":
        report["artifacts"]["os_summary"]["unapproved_metadata"] = "synthetic-do-not-publish"
    elif variant == "unknown_partial_group":
        report["errors"] = ["synthetic-unknown-group"]
    elif variant == "invalid_channel":
        report["artifacts"]["event_metadata"][0]["channel"] = "SyntheticUnapproved"
    elif variant == "invalid_service":
        report["artifacts"]["service_state"][0]["service"] = "SyntheticUnapproved"
    elif variant == "message":
        report["artifacts"]["event_metadata"][0]["MESSAGE"] = "synthetic-do-not-publish"
    elif variant == "stale_event":
        report["artifacts"]["event_metadata"][0]["occurred_at"] = (
            datetime.now(timezone.utc) - timedelta(minutes=45)
        ).isoformat().replace("+00:00", "Z")
    elif variant == "bad_priority":
        report["artifacts"]["event_metadata"][0]["priority"] = 8
    elif variant == "invalid_source":
        report["artifacts"]["event_metadata"][0]["source"] = "unapproved.service"
    elif variant == "wrong_distribution":
        report["artifacts"]["os_summary"]["distribution"] = "debian"
    path = _artifact_path(root, nonce)
    if variant == "duplicate_key":
        payload = json.dumps(report).replace('"errors": []', '"errors": [], "errors": []')
        assert payload.count('"errors"') == 2
        path.write_text(payload, encoding="utf-8")
    elif variant == "oversize":
        path.write_bytes(b" " * (2 * 1024 * 1024))
    elif variant == "symlink":
        benign = tmp_path / "synthetic-report.json"
        benign.write_text(json.dumps(report), encoding="utf-8")
        path.symlink_to(benign)
    elif variant == "symlinked_agent_dir":
        benign_dir = tmp_path / "synthetic-other-directory"
        benign_dir.mkdir()
        (benign_dir / path.name).write_text(json.dumps(report), encoding="utf-8")
        path.parent.rmdir()  # test-owned empty fixture directory
        path.parent.symlink_to(benign_dir, target_is_directory=True)
    else:
        path.write_text(json.dumps(report), encoding="utf-8")
    result = _read(client, incident, attempt)
    assert result["state"] == "failed" and result["artifacts"] == []
    assert "synthetic-do-not-publish" not in json.dumps(result)
    assert len(_dispatches(wazuh_mock)) == 1


@pytest.mark.parametrize("change", ["not_allowlisted", "windows", "unknown", "debian", "missing", "reregistered", "changed_platform"])
def test_target_must_match_exact_allowlisted_linux_platform_and_registered_identity(
    client, db_session, wazuh_mock, triage_context, monkeypatch, change,
):
    incident, _, agent = triage_context
    if change == "not_allowlisted":
        monkeypatch.setattr(settings, "triage_allowed_targets", "{}")
        assert _prepare(client, incident)["plan"] is None
    elif change in {"windows", "unknown", "debian", "missing"}:
        agent["os"] = {"platform": change} if change != "missing" else {}
        assert _prepare(client, incident)["plan"] is None
    else:
        plan = _prepare(client, incident)["plan"]
        assert plan is not None
        if change == "reregistered":
            agent["dateAdd"] = "2026-01-03T00:00:00Z"
        else:
            agent["os"] = {"platform": "debian"}
        result = submit_response(client, incident, plan)
        assert result.status_code == 409 or (
            result.status_code == 200 and result.json()["execution"]["executed"] is False
        )
    assert _dispatches(wazuh_mock) == []


def test_other_analyst_cannot_read_an_owned_incidents_triage(
    client, db_session, wazuh_mock, triage_context,
):
    incident, root, _ = triage_context
    db_session.add_all([
        User(id=2, username="synthetic-owner", password_hash="synthetic", role="analyst"),
        User(id=3, username="synthetic-unrelated", password_hash="synthetic", role="analyst"),
    ])
    db_session.commit()
    app.dependency_overrides[get_current_user] = lambda: User(id=2, username="synthetic-owner", role="analyst")
    _, attempt, nonce = _begin(client, db_session, wazuh_mock, incident)
    _artifact_path(root, nonce).write_text(json.dumps(_report(incident, nonce)), encoding="utf-8")
    app.dependency_overrides[get_current_user] = lambda: User(id=3, username="synthetic-unrelated", role="analyst")
    reply = client.get(_status_path(incident, attempt))
    assert reply.status_code == 403
    assert "systemd-journald.service" not in reply.text
    app.dependency_overrides[get_current_user] = lambda: User(id=2, username="synthetic-owner", role="analyst")
    assert _read(client, incident, attempt)["state"] == "collected"
    assert len(_dispatches(wazuh_mock)) == 1


def test_legacy_collect_plan_cannot_dispatch_on_current_backend(
    client, db_session, wazuh_mock, triage_context,
):
    from app.services.response_plans import response_scope
    from app.services.wazuh_api import manager_identity

    incident_id, _, _ = triage_context
    incident = db_session.get(Incident, incident_id)
    playbook = db_session.query(Playbook).filter_by(name=ACTION).one()
    # Exact persisted shape from before typed triage routes existed.
    row = ResponsePlan(
        incident_id=incident_id,
        analysis_version=0,
        action=ACTION,
        playbook_id=playbook.id,
        requires_confirmation=False,
        requested_by="tester",
        route={
            "scope": response_scope(incident, ACTION),
            "recipient": {"id": AGENT, "name": HOST, "registered_at": REGISTERED},
            "manager": manager_identity(),
        },
    )
    db_session.add(row)
    db_session.commit()
    reply = submit_response(client, incident_id, {
        "id": row.id, "analysis_version": 0, "action": ACTION, "requires_confirmation": False,
    })
    assert reply.status_code == 409
    assert _dispatches(wazuh_mock) == []
    assert db_session.query(ResponseAction).count() == 0


def test_result_is_not_reconciled_while_delivery_is_still_dispatching(
    client, db_session, wazuh_mock, triage_context,
):
    incident, root, _ = triage_context
    _, attempt, nonce = _begin(client, db_session, wazuh_mock, incident)
    record = db_session.get(ResponseAction, attempt, populate_existing=True)
    accepted = dict(record.metadata_json)
    record.metadata_json = {**accepted, "state": "dispatching"}
    db_session.commit()
    _artifact_path(root, nonce).write_text(json.dumps(_report(incident, nonce)), encoding="utf-8")
    assert _read(client, incident, attempt)["state"] == "awaiting"
    db_session.refresh(record)
    assert "report" not in record.metadata_json["triage"]
    record.metadata_json = accepted
    db_session.commit()
    assert _read(client, incident, attempt)["state"] == "collected"
    assert len(_dispatches(wazuh_mock)) == 1


def test_nullable_event_id_and_rolling_release_are_not_result_loss(
    client, db_session, wazuh_mock, triage_context,
):
    incident, root, _ = triage_context
    _plan, attempt, nonce = _begin(client, db_session, wazuh_mock, incident)
    report = _report(incident, nonce)
    report["artifacts"]["os_summary"]["release"] = None
    report["artifacts"]["event_metadata"][0]["event_id"] = None
    _artifact_path(root, nonce).write_text(json.dumps(report), encoding="utf-8")
    outcome = _read(client, incident, attempt)
    data = {entry["kind"]: entry["data"] for entry in outcome["artifacts"]}
    assert outcome["state"] == "collected"
    assert data == report["artifacts"]


def test_no_usable_section_cannot_be_reported_as_partial_success(
    client, db_session, wazuh_mock, triage_context,
):
    incident, root, _ = triage_context
    _plan, attempt, nonce = _begin(client, db_session, wazuh_mock, incident)
    report = _report(incident, nonce)
    report["artifacts"] = {
        "event_channels": [{"channel": "system_journal", "available": False, "sample_count": 0}],
    }
    report["errors"] = ["os_summary", "event_metadata", "service_state"]
    _artifact_path(root, nonce).write_text(json.dumps(report), encoding="utf-8")
    outcome = _read(client, incident, attempt)
    assert outcome["state"] == "failed" and not outcome["artifacts"]


@pytest.mark.parametrize("mode", ["sample_count", "availability"])
def test_inconsistent_journal_status_does_not_produce_artifacts(
    client, db_session, wazuh_mock, triage_context, mode,
):
    incident, root, _ = triage_context
    _plan, attempt, nonce = _begin(client, db_session, wazuh_mock, incident)
    report = _report(incident, nonce)
    info = report["artifacts"]["event_channels"][0]
    if mode == "sample_count":
        info["sample_count"] = 2
    else:
        info["available"] = False
    _artifact_path(root, nonce).write_text(json.dumps(report), encoding="utf-8")
    outcome = _read(client, incident, attempt)
    assert outcome["state"] == "failed"
    assert outcome["errors"] == ["report_invalid"] and not outcome["artifacts"]


def test_historical_profile_receipt_is_not_linux_triage(
    client, db_session, wazuh_mock, triage_context,
):
    incident, _root, _ = triage_context
    _plan, attempt_id, _nonce = _begin(client, db_session, wazuh_mock, incident)
    record = db_session.get(ResponseAction, attempt_id)
    meta = dict(record.metadata_json)
    record.metadata_json = {
        **meta,
        "route": {**meta["route"], "triage_profile": "windows_system_metadata_v1"},
        "triage": {**meta["triage"], "profile": "windows_system_metadata_v1",
                   "report": {"state": "collected", "artifacts": [{"kind": "os_summary"}]}},
    }
    db_session.commit()
    before = list(wazuh_mock.requests)
    assert client.get(_status_path(incident, attempt_id)).status_code == 404
    assert wazuh_mock.requests == before
