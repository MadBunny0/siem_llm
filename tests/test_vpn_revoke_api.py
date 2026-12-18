"""PostgreSQL and FastAPI acceptance tests; simulated controller, no traffic."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from copy import deepcopy
from threading import Event as Signal

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import AuditLog, Incident, ResponseAction, ResponsePlan, User
from app.services.auth import get_current_user
from app.services import vpn_control
from tests.test_responses_api import client, mock_api, new_event, plan_payload, prepare, put_requests, seed_incident
from tests.test_routes import API


def history(db, incident_id):
    with Session(bind=db.bind) as read:
        return [r.event_type for r in read.scalars(select(AuditLog).where(
            AuditLog.incident_id == incident_id,
        ).order_by(AuditLog.id)).all()]


@pytest.fixture
def server(monkeypatch, db_session):
    class Mock:
        identity = None
        calls = []
        stages = []
        revoke_state = "revoked"
        session_state = "disconnected"
        incident_id = None
        during_revoke = None

        def request(self, name, data):
            self.calls.append((name, deepcopy(data)))
            if name == "binding":
                identity = {"profile": vpn_control.PROFILE, "server": "test-vpn", "generation": "b"*64,
                            "binding": {**data, "account": "synthetic-user", "serial": "101", "fingerprint": "a"*64}}
                if self.identity is not None:
                    identity["binding"].update(self.identity)
                return identity
            assert name in {"revoke", "disconnect"}
            assert data["binding"]["account"] == "synthetic-user"
            self.stages.append(history(db_session, self.incident_id))
            if name == "revoke":
                if self.during_revoke:
                    self.during_revoke()
                return {**data, "state": self.revoke_state}
            return {**data, "state": self.session_state}

    fake = Mock()
    monkeypatch.setattr(settings, "jwt_secret", "synthetic-test-signing-secret-not-a-deployment-value")
    monkeypatch.setattr(settings, "vpn_control_url", "https://127.0.0.1:18443")
    monkeypatch.setattr(settings, "vpn_control_server_id", "test-vpn")
    monkeypatch.setattr(vpn_control, "_request", fake.request)
    yield fake


def setup(client, db_session, server):
    incident_id = seed_incident(db_session, critical=False, actions=("terminate_vpn",))
    server.incident_id = incident_id
    res = prepare(client, incident_id, action="terminate_vpn")
    assert res.status_code == 200 and res.json()["plan"]
    return incident_id, res.json()["plan"]


def action(client, incident_id, plan, path="confirm-action"):
    return client.post(f"{API}/incidents/{incident_id}/{path}", json=plan_payload(plan))


def effect_calls(server):
    return [(name, fields) for name, fields in server.calls if name != "binding"]


def test_exact_approval_commits_revocation_before_openvpn_session_stage(client, db_session, mock_api, server):
    incident_id, plan = setup(client, db_session, server)
    assert plan["requires_confirmation"] and not plan.get("agent_id")
    assert plan["vpn"] == {"profile": vpn_control.PROFILE, "server": "test-vpn", "account": "synthetic-user",
                           "certificate_serial": "101", "certificate_fingerprint": "a"*64}
    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert detail["action_plans"][0]["vpn"] == plan["vpn"] and not effect_calls(server)
    assert action(client, incident_id, plan, "execute-action").status_code == 409
    response = action(client, incident_id, plan)
    assert response.status_code == 200, response.text
    execution = response.json()["execution"]
    assert execution["state"] == "vpn_session_disconnected" and execution["executed"]
    assert execution["vpn_revocation"] == "verified" and execution["vpn_session"] == "disconnected"
    calls = effect_calls(server)
    assert [name for name, _ in calls] == ["revoke", "disconnect"]
    assert calls[0][1] == calls[1][1]
    assert server.stages[0][-2:] == ["response_dispatch_recorded", "vpn_revocation_requested"]
    assert server.stages[1][-2:] == ["vpn_revocation_verified", "vpn_disconnect_requested"]
    assert history(db_session, incident_id)[-2:] == ["vpn_disconnect_outcome", "response_dispatch_outcome"]
    result = client.post(f"{API}/incidents/{incident_id}/reset-actions").json()
    assert result["undo"][0]["reason"] == "rollback_not_supported"
    assert result["manual_actions"]["terminate_vpn"]["state"] == "vpn_session_disconnected"
    assert action(client, incident_id, plan).status_code == 409 and len(effect_calls(server)) == 2
    assert put_requests(mock_api) == []


@pytest.mark.parametrize("revoke,session,expected,n", [
    ("revoke_unknown", "disconnected", "vpn_revoke_unknown", 1),
    ("not_revoked", "disconnected", "not_started", 1),
    ("revoked", "session_unknown", "vpn_blocked_session_unverified", 2),
    ("revoked", "no_session", "vpn_blocked_no_session", 2),
])
def test_bounded_stages_and_partial_report(client, db_session, server, revoke, session, expected, n):
    incident_id, plan = setup(client, db_session, server)
    server.revoke_state, server.session_state = revoke, session
    res = action(client, incident_id, plan)
    assert res.status_code == 200
    execute = res.json()["execution"]
    assert execute["state"] == expected and execute["executed"] == (session == "no_session")
    assert len(effect_calls(server)) == n
    if n == 1:
        assert execute["vpn_session"] == "not_requested" and "vpn_disconnect_requested" not in history(db_session, incident_id)
    assert action(client, incident_id, plan).status_code == 409
    assert len(effect_calls(server)) == n


def test_changed_enrolment_and_operator_role_prevent_old_approval(client, db_session, server):
    from app.main import app
    incident_id, plan = setup(client, db_session, server)
    app.dependency_overrides[get_current_user] = lambda: User(id=1, username="tester", role="analyst")
    assert action(client, incident_id, plan).status_code == 403
    app.dependency_overrides[get_current_user] = lambda: User(id=1, username="tester", role="admin")
    server.identity = {"serial": "102"}
    assert action(client, incident_id, plan).status_code == 409
    server.identity = {"account": "other"}
    assert prepare(client, incident_id, action="terminate_vpn").json()["plan"] is None
    assert not effect_calls(server) and db_session.scalars(select(ResponseAction)).first() is None


def test_old_previews_blocked_and_legacy_actions_remain_visible(client, db_session, mock_api, server):
    from tests.test_execution import add_playbook
    incident_id, _ = setup(client, db_session, server)
    for key in ("terminate_vpn", "disable_account"):
        playbook = add_playbook(db_session, key)
        incident = db_session.get(Incident, incident_id)
        legacy = ResponsePlan(incident_id=incident_id, action=key, analysis_version=0,
                              route={"scope":{"target":"synthetic-user"},"recipient":{"id":"001"}},
                              requires_confirmation=True, playbook_id=playbook.id, requested_by="tester")
        db_session.add(legacy)
        db_session.add(ResponseAction(incident_id=incident_id, action_type=key, initiated_by="manual:tester",
                                      metadata_json={"mode":"real", "state":"manager_accepted", "target":"synthetic-user"}))
        db_session.commit()
        assert action(client, incident_id, {"id":legacy.id,"action":key,"analysis_version":0}).status_code == 409
    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert len(detail["action_plans"]) == 1 and detail["action_plans"][0]["vpn"]
    ledger = client.get(f"{API}/responses/state").json()
    assert {x["action"] for x in ledger[0]["actions"]} == {"terminate_vpn", "disable_account"}
    assert put_requests(mock_api) == [] and not effect_calls(server)


def test_concurrent_confirmations_for_same_certificate_in_two_incidents(client, db_session, server):
    incident_id, first = setup(client, db_session, server)
    asset = db_session.get(Incident, incident_id).asset
    second = Incident(title="Second synthetic case", description="synthetic", severity="high", asset=asset)
    second.events.append(new_event(asset))
    db_session.add(second)
    db_session.commit()
    other_id = second.id
    other = prepare(client, other_id, action="terminate_vpn").json()["plan"]
    entered, finish = Signal(), Signal()

    def hold_first():
        entered.set()
        assert finish.wait(7)

    server.during_revoke = hold_first
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = pool.submit(action, client, incident_id, first)
        try:
            assert entered.wait(7)
            assert pool.submit(action, client, other_id, other).result(timeout=6).status_code == 409
        finally:
            finish.set()
        assert pending.result(timeout=7).json()["execution"]["state"] == "vpn_session_disconnected"
    assert [name for name, _ in effect_calls(server)] == ["revoke", "disconnect"]
    assert len(db_session.scalars(select(ResponseAction)).all()) == 1
