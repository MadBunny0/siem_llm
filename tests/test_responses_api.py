"""Defensive response workflow through FastAPI; no external calls."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from threading import Event as ThreadEvent

import httpx
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

import app.services.wazuh_api as wazuh_api
from app.models import Analysis, Asset, Base, Event, Incident, ResponseAction, User
from app.services.auth import get_current_user
from tests.test_execution import MockWazuhAPI, add_playbook
from tests.test_routes import API


@pytest.fixture
def engine(tmp_path):
    """Use a file database so a second connection can prove a commit."""
    engine = create_engine(f"sqlite:///{tmp_path / 'responses.db'}")
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def client(client):
    from app.main import app

    app.dependency_overrides[get_current_user] = lambda: User(
        id=1, username="tester", role="admin"
    )
    yield client


@pytest.fixture(autouse=True)
def mock_api(monkeypatch):
    api = MockWazuhAPI()

    def create_client():
        return httpx.Client(
            transport=httpx.MockTransport(lambda request: api.handler(request)),
            base_url="https://wazuh-mock.invalid",
            timeout=5,
        )

    monkeypatch.setattr(wazuh_api, "_create_client", create_client)
    return api


def new_event(asset, src_ip="192.0.2.10", agent_id="001"):
    return Event(
        timestamp=datetime.now(timezone.utc),
        source=asset.name,
        event_type="authentication_failed",
        user="synthetic-user",
        src_ip=src_ip,
        asset_id=asset.id,
        raw_data={
            "agent": {"id": agent_id, "name": asset.name},
            "data": {"srcip": src_ip, "dstuser": "synthetic-user"},
        },
    )


def seed_incident(db, critical=False, actions=("block_ip",)):
    for action in actions:
        add_playbook(db, action)
    asset = Asset(
        name="mail-prod-01", type="server",
        criticality="critical" if critical else "high",
    )
    db.add(asset)
    db.flush()
    incident = Incident(
        title="Synthetic incident", description="synthetic",
        severity="critical" if critical else "high", asset_id=asset.id,
    )
    incident.events.append(new_event(asset))
    db.add(incident)
    db.commit()
    return incident.id


def version_analysis(db, incident_id, actions="block_ip"):
    analysis = Analysis(
        incident_id=incident_id, model="mock", prompt="synthetic",
        description="synthetic", recommended_action=actions,
        response_raw={},
    )
    db.add(analysis)
    db.commit()
    return analysis.id


def prepare(client, incident_id, action="block_ip", version=0):
    return client.post(
        f"{API}/incidents/{incident_id}/prepare-action",
        json={"action": action, "analysis_version": version},
    )


def plan_payload(plan, **changes):
    return {
        "plan_id": plan["id"], "analysis_version": plan["analysis_version"],
        "action": plan["action"], **changes,
    }


def put_requests(api):
    return [
        (path, body) for method, path, body in api.requests
        if method == "PUT" and path.startswith("/active-response")
    ]


def legacy_record(db, incident_id, action, metadata):
    record = ResponseAction(
        incident_id=incident_id, action_type=action,
        initiated_by="manual:tester", metadata_json={"mode": "real", **metadata},
    )
    db.add(record)
    db.commit()
    return record.id


def test_confirm_consumes_only_exact_plan_and_ignores_replay(client, db_session, mock_api):
    incident_id = seed_incident(db_session, critical=True, actions=("block_ip", "terminate_vpn"))
    version = version_analysis(db_session, incident_id, actions="block_ip, terminate_vpn")
    prepared = prepare(client, incident_id, version=version)
    assert prepared.status_code == 200
    plan = prepared.json()["plan"]
    assert {key: plan[key] for key in (
        "action", "analysis_version", "requires_confirmation", "target",
        "asset_name", "agent_id", "agent_name",
    )} == {
        "action": "block_ip", "analysis_version": version, "requires_confirmation": True,
        "target": "192.0.2.10", "asset_name": "mail-prod-01", "agent_id": "001",
        "agent_name": "mail-prod-01",
    }
    other_plan = prepare(client, incident_id, action="terminate_vpn", version=version).json()["plan"]
    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert detail["analysis_version"] == version
    assert {row["id"] for row in detail["action_plans"]} == {plan["id"], other_plan["id"]}
    assert put_requests(mock_api) == []

    base = f"{API}/incidents/{incident_id}"
    assert client.post(f"{base}/execute-action", json=plan_payload(plan)).status_code == 409
    assert client.post(
        f"{base}/confirm-action", json=plan_payload(plan, action="terminate_vpn"),
    ).status_code == 409
    assert client.post(
        f"{base}/confirm-action", json=plan_payload(plan, analysis_version=0),
    ).status_code == 409
    assert client.post(f"{base}/confirm-action").status_code == 422
    assert client.post(f"{base}/execute-action", json={"action": "block_ip"}).status_code == 422
    assert put_requests(mock_api) == []

    response = client.post(f"{base}/confirm-action", json=plan_payload(plan))
    assert response.status_code == 200
    execution = response.json()["execution"]
    assert execution["state"] == "manager_accepted"
    assert execution["executed"] is False
    assert put_requests(mock_api) == [(
        "/active-response?agents_list=001",
        {"command": "!block-ip.sh", "arguments": ["add", "192.0.2.10"]},
    )]

    assert client.post(f"{base}/confirm-action", json=plan_payload(plan)).status_code == 409
    assert len(put_requests(mock_api)) == 1
    assert db_session.scalar(select(ResponseAction)).metadata_json["plan_id"] == plan["id"]
    detail = client.get(base).json()
    assert {row["id"] for row in detail["action_plans"]} == {other_plan["id"]}


def test_prepared_action_is_stale_after_new_analysis(client, db_session, mock_api):
    incident_id = seed_incident(db_session, critical=True)
    old_version = version_analysis(db_session, incident_id)
    plan = prepare(client, incident_id, version=old_version).json()["plan"]
    new_version = version_analysis(db_session, incident_id)
    assert new_version != old_version
    response = client.post(
        f"{API}/incidents/{incident_id}/confirm-action", json=plan_payload(plan),
    )
    assert response.status_code == 409
    assert put_requests(mock_api) == []
    assert db_session.scalars(select(ResponseAction)).all() == []
    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert detail["analysis_version"] == new_version
    assert not detail["action_plans"]


@pytest.mark.parametrize("ambiguity", ["source_targets", "agent_identity"])
def test_prepare_refuses_ambiguous_evidence(client, db_session, mock_api, ambiguity):
    incident_id = seed_incident(db_session)
    incident = db_session.get(Incident, incident_id)
    if ambiguity == "source_targets":
        incident.events.append(new_event(incident.asset, src_ip="192.0.2.20"))
        db_session.commit()
    else:
        mock_api.agents.append({"id": "003", "name": "mail-prod-01", "status": "active"})

    response = prepare(client, incident_id)
    assert response.status_code == 200
    assert response.json()["plan"] is None
    assert put_requests(mock_api) == []
    assert db_session.scalars(select(ResponseAction)).all() == []


def test_new_conflicting_evidence_invalidates_saved_scope(client, db_session, mock_api):
    incident_id = seed_incident(db_session)
    plan = prepare(client, incident_id).json()["plan"]
    incident = db_session.get(Incident, incident_id)
    incident.events.append(new_event(incident.asset, src_ip="192.0.2.20"))
    db_session.commit()

    response = client.post(
        f"{API}/incidents/{incident_id}/execute-action", json=plan_payload(plan),
    )
    assert response.status_code == 409
    assert not put_requests(mock_api)
    assert db_session.scalars(select(ResponseAction)).all() == []


def test_recipient_reenrollment_does_not_redirect_or_send(client, db_session, mock_api):
    incident_id = seed_incident(db_session)
    plan = prepare(client, incident_id).json()["plan"]
    old_agent = next(agent for agent in mock_api.agents if agent["id"] == "001")
    old_agent["name"] = "different-agent"
    mock_api.agents.append({"id": "003", "name": "mail-prod-01", "status": "active"})

    response = client.post(
        f"{API}/incidents/{incident_id}/execute-action", json=plan_payload(plan),
    )
    assert response.status_code == 200
    assert response.json()["execution"]["state"] == "not_started"
    assert response.json()["execution"]["executed"] is False
    assert not put_requests(mock_api)
    record = db_session.scalars(select(ResponseAction)).one()
    assert record.metadata_json["state"] == "not_started"
    assert record.metadata_json["wazuh"]["agent_id"] == "001"


def test_dispatch_attempt_visible_in_separate_session_and_claimed_once(
    client, db_session, mock_api, engine, monkeypatch,
):
    incident_id = seed_incident(db_session, critical=True)
    version = version_analysis(db_session, incident_id)
    plan = prepare(client, incident_id, version=version).json()["plan"]
    endpoint = f"{API}/incidents/{incident_id}/confirm-action"
    started = ThreadEvent()
    release = ThreadEvent()
    handler = mock_api.handler

    def inspect_dispatch(request):
        if request.method == "PUT":
            with Session(engine) as observer:
                attempt = observer.scalars(select(ResponseAction)).one()
                assert attempt.incident_id == incident_id
                assert attempt.action_type == "block_ip"
                assert attempt.metadata_json["state"] == "dispatching"
                assert attempt.metadata_json["analysis_version"] == version
                assert attempt.metadata_json["plan_id"] == plan["id"]
                assert attempt.metadata_json["wazuh"]["agent_id"] == "001"
                assert attempt.metadata_json["target"] == "192.0.2.10"
            started.set()
            assert release.wait(10), "mock delivery timed out"
        return handler(request)

    monkeypatch.setattr(mock_api, "handler", inspect_dispatch)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(client.post, endpoint, json=plan_payload(plan))
        try:
            assert started.wait(5), "no committed attempt before manager PUT"
            second = pool.submit(client.post, endpoint, json=plan_payload(plan))
            assert second.result(timeout=5).status_code == 409
        finally:
            release.set()
        result = first.result(timeout=5)
    assert result.status_code == 200
    assert result.json()["execution"]["state"] == "manager_accepted"
    assert len(put_requests(mock_api)) == 1
    with Session(engine) as observer:
        assert observer.scalars(select(ResponseAction)).one().metadata_json["state"] == "manager_accepted"


def test_http_timeout_after_send_is_unknown_and_cannot_replay(
    client, db_session, mock_api, monkeypatch,
):
    incident_id = seed_incident(db_session)
    plan = prepare(client, incident_id).json()["plan"]
    endpoint = f"{API}/incidents/{incident_id}/execute-action"
    handler = mock_api.handler

    def timeout_after_dispatch(request):
        response = handler(request)
        if request.method == "PUT":
            raise httpx.ReadTimeout("synthetic response lost", request=request)
        return response

    monkeypatch.setattr(mock_api, "handler", timeout_after_dispatch)
    first = client.post(endpoint, json=plan_payload(plan))
    assert first.status_code == 200
    assert first.json()["execution"]["state"] == "delivery_unknown"
    assert first.json()["execution"]["executed"] is False
    assert db_session.scalar(select(ResponseAction)).metadata_json["state"] == "delivery_unknown"
    assert client.post(endpoint, json=plan_payload(plan)).status_code == 409
    fresh_plan = prepare(client, incident_id).json()["plan"]
    assert client.post(endpoint, json=plan_payload(fresh_plan)).status_code == 409
    assert len(put_requests(mock_api)) == 1


def test_wazuh_http_success_for_different_recipient_is_not_receipt(client, db_session, mock_api):
    incident_id = seed_incident(db_session)
    plan = prepare(client, incident_id).json()["plan"]
    mock_api.ar_responses.append({
        "data": {"affected_items": ["002"], "total_affected_items": 1,
                 "total_failed_items": 0, "failed_items": []},
        "error": 0,
    })
    response = client.post(
        f"{API}/incidents/{incident_id}/execute-action", json=plan_payload(plan),
    )
    assert response.status_code == 200
    assert response.json()["execution"]["state"] == "delivery_unknown"
    assert response.json()["execution"]["executed"] is False
    assert db_session.scalar(select(ResponseAction)).metadata_json["state"] == "delivery_unknown"
    assert len(put_requests(mock_api)) == 1


@pytest.mark.parametrize("reversible, manager_down", [(False, False), (True, False), (True, True)])
def test_reset_actions_reports_vpn_rollback_unsupported(
    client, db_session, mock_api, reversible, manager_down,
):
    incident_id = seed_incident(db_session)
    vpn_id = legacy_record(db_session, incident_id, "terminate_vpn", {
        "target": "synthetic-user",
        "wazuh": {"agent_id": "001", "agent_name": "mail-prod-01", "command": "!kill-vpn.sh",
                  "arguments": ["kill", "synthetic-user"]},
    })
    if reversible:
        plan = prepare(client, incident_id).json()["plan"]
        setup_response = client.post(
            f"{API}/incidents/{incident_id}/execute-action", json=plan_payload(plan),
        )
        assert setup_response.status_code == 200
        assert setup_response.json()["execution"]["state"] == "manager_accepted"
    mock_api.requests.clear()
    mock_api.net_error = manager_down

    response = client.post(f"{API}/incidents/{incident_id}/reset-actions")
    assert response.status_code == 200
    payload = response.json()
    assert payload["reset"] is True
    results = {row["action"]: row for row in payload["undo"]}
    assert results["terminate_vpn"]["executed"] is False
    assert results["terminate_vpn"]["reason"] == "rollback_not_supported"
    assert "undone_at" not in db_session.get(ResponseAction, vpn_id).metadata_json
    assert len(put_requests(mock_api)) == (1 if reversible and not manager_down else 0)
    if reversible and not manager_down:
        assert results["block_ip"]["state"] == "manager_accepted"
        assert results["block_ip"]["executed"] is False
    if not reversible:
        assert mock_api.requests == []


def test_reset_records_manager_ack_for_saved_rollback_without_marking_undone(
    client, db_session, mock_api, engine, monkeypatch,
):
    incident_id = seed_incident(db_session)
    plan = prepare(client, incident_id).json()["plan"]
    base = f"{API}/incidents/{incident_id}"
    response = client.post(f"{base}/execute-action", json=plan_payload(plan))
    assert response.status_code == 200
    assert response.json()["execution"]["state"] == "manager_accepted"
    # New evidence changes the current IP. Reset must keep the original target.
    incident = db_session.get(Incident, incident_id)
    incident.events.append(new_event(incident.asset, src_ip="192.0.2.20"))
    db_session.commit()

    handler = mock_api.handler

    def inspect_rollback(request):
        if request.method == "PUT":
            with Session(engine) as observer:
                attempt = observer.scalars(select(ResponseAction)).one()
                assert attempt.metadata_json["rollback"]["state"] == "dispatching"
                assert "undone_at" not in attempt.metadata_json
            assert json.loads(request.content)["arguments"] == ["delete", "192.0.2.10"]
            assert request.url.params["agents_list"] == "001"
        return handler(request)

    monkeypatch.setattr(mock_api, "handler", inspect_rollback)
    response = client.post(f"{base}/reset-actions")
    assert response.status_code == 200
    undo = response.json()["undo"]
    assert len(undo) == 1
    assert undo[0]["state"] == "manager_accepted"
    assert undo[0]["executed"] is False
    db_session.expire_all()
    record = db_session.scalar(select(ResponseAction))
    assert record.metadata_json["rollback"]["state"] == "manager_accepted"
    assert response.json()["manual_actions"]["block_ip"]["rollback_state"] == "manager_accepted"
    assert "undone_at" not in record.metadata_json
    assert client.post(f"{base}/reset-actions").status_code == 200
    assert len(put_requests(mock_api)) == 2

    summary = client.get(f"{API}/responses/state")
    assert summary.status_code == 200
    item = summary.json()[0]
    assert item["incident_id"] == incident_id
    assert item["actions"][0]["target"] == "192.0.2.10"
    assert item["actions"][0]["state"] == "manager_accepted"
    assert item["actions"][0]["rollback_state"] == "manager_accepted"


def test_reset_refuses_to_guess_legacy_missing_recipient(client, db_session, mock_api):
    incident_id = seed_incident(db_session)
    record_id = legacy_record(db_session, incident_id, "block_ip", {"target": "192.0.2.10"})
    response = client.post(f"{API}/incidents/{incident_id}/reset-actions")
    assert response.status_code == 200
    assert all(not row["executed"] for row in response.json()["undo"])
    assert put_requests(mock_api) == []
    assert "undone_at" not in db_session.get(ResponseAction, record_id).metadata_json


def test_responses_state_empty(client):
    response = client.get(f"{API}/responses/state")
    assert response.status_code == 200
    assert response.json() == []
