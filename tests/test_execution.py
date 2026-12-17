"""Tests of frozen scope and manager receipts using only MockTransport."""

from datetime import datetime, timezone

import httpx
import pytest

import app.services.wazuh_api as wazuh_api
from app.models import Asset, Event, Incident, Playbook
from app.services.execution import _send_saved, WAZUH_AR_COMMANDS
from app.services.response_plans import PlanUnavailable, prepare_route, response_scope


class MockWazuhAPI:
    """Фейк Wazuh Manager API на httpx.MockTransport: фиксирует запросы,
    поведение настраивается атрибутами (агенты, ошибки, статусы)."""

    def __init__(self):
        self.requests = []  # (method, path, payload)
        self.agents = [
            {"id": "001", "name": "mail-prod-01", "status": "active"},
            {"id": "002", "name": "wks-finance-12", "status": "active"},
        ]
        self.ar_status = 200
        self.ar_responses = []  # ответы на PUT /active-response по порядку
        self.net_error = False
        self.reject_token_once = False  # 401 на первый запрос с токеном
        self._token_rejected = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        payload = None
        if request.content:
            import json

            payload = json.loads(request.content)
        path_q = request.url.path + (
            f"?{request.url.query.decode()}" if request.url.query else ""
        )
        self.requests.append((request.method, path_q, payload))
        if self.net_error:
            raise httpx.ConnectError("connection refused", request=request)
        if request.url.path == "/security/user/authenticate" and request.method == "POST":
            return httpx.Response(200, json={"data": {"token": "jwt-test"}})
        if self.reject_token_once and not self._token_rejected:
            # 401 на первый запрос с токеном (любой, кроме аутентификации) —
            # проверка ре-аутентификации
            self._token_rejected = True
            return httpx.Response(401, json={"error": "invalid token"})
        if request.url.path == "/agents" and request.method == "GET":
            agent_id = request.url.params.get("agents_list")
            items = [item for item in self.agents if agent_id is None or item["id"] == agent_id]
            return httpx.Response(200, json={
                "data": {"affected_items": items, "total_affected_items": len(items)},
                "error": 0,
            })
        if request.url.path == "/active-response" and request.method == "PUT":
            # формат Wazuh 4.7.4: PUT /active-response?agents_list=<id>,
            # тело {command, arguments} (agents в теле удалены в 4.x API)
            if self.ar_status >= 400:
                return httpx.Response(self.ar_status, json={"error": "delivery failed"})
            body = self.ar_responses.pop(0) if self.ar_responses else {
                "data": {"affected_items": [request.url.params["agents_list"]],
                         "total_affected_items": 1, "total_failed_items": 0},
                "error": 0,
            }
            return httpx.Response(200, json=body)
        return httpx.Response(404, json={"error": "not found"})


@pytest.fixture(autouse=True)
def mock_api(monkeypatch):
    """Автоматическая подмена Wazuh API во всех тестах модуля (сетевых вызовов нет)."""
    api = MockWazuhAPI()

    def create_client():
        return httpx.Client(
            transport=httpx.MockTransport(api.handler),
            base_url="https://wazuh-mock:55000",
            timeout=5,
        )

    monkeypatch.setattr(wazuh_api, "_create_client", create_client)
    yield api


def add_playbook(db, action="block_ip"):
    playbook = Playbook(
        name=f"pb_{action}",
        description=f"Сценарий {action}",
        trigger_conditions={},
        allowed_actions=[action],
        steps=[{"action": action}],
    )
    db.add(playbook)
    db.flush()
    return playbook


def incident_with_evidence(db):
    asset = Asset(name="mail-prod-01", type="server")
    incident = Incident(title="Synthetic", description="Synthetic", severity="critical", asset=asset)
    event = Event(
        timestamp=datetime.now(timezone.utc), source="192.0.2.10", event_type="test",
        src_ip="192.0.2.10", user="operator-example",
        raw_data={"agent": {"id": "001", "name": asset.name},
                  "data": {"srcip": "192.0.2.10", "dstuser": "operator-example"}},
    )
    incident.events.append(event)
    db.add(incident)
    db.flush()
    return incident


@pytest.mark.parametrize("action, expected", [
    ("block_ip", "192.0.2.10"),
    ("disable_account", "operator-example"),
    ("terminate_vpn", "operator-example"),
    ("isolate_host", "mail-prod-01"),
    ("monitor", "incident_id"),
    ("collect_evidence", "incident_id"),
])
def test_action_scope_keeps_protected_asset_recipient_and_target_separate(db, mock_api, action, expected):
    incident = incident_with_evidence(db)
    scope = response_scope(incident, action)
    if expected == "incident_id":
        expected = str(incident.id)
    assert scope["target"] == expected
    assert scope["asset_name"] == "mail-prod-01"
    assert scope["source_ips"] == ["192.0.2.10"]
    assert prepare_route(scope)["recipient"]["id"] == "001"
    assert all(method != "PUT" for method, *_ in mock_api.requests)


def test_user_ambiguity_fails_closed_even_when_event_allocation_matches(db, mock_api):
    incident = incident_with_evidence(db)
    incident.events[0].raw_data = {
        "agent": {"id": "001", "name": incident.asset.name},
        "data": {"dstuser": "operator-one", "user": "operator-two"},
    }
    with pytest.raises(PlanUnavailable):
        response_scope(incident, "terminate_vpn")
    assert mock_api.requests == []


def test_preparation_fails_when_manager_inventory_has_duplicate_name(db, mock_api):
    mock_api.agents.append({"id": "099", "name": "mail-prod-01"})
    scope = response_scope(incident_with_evidence(db), "block_ip")
    with pytest.raises(PlanUnavailable):
        prepare_route(scope)


def test_registry_read_can_reauthenticate(mock_api):
    mock_api.reject_token_once = True
    with wazuh_api.WazuhClient() as client:
        assert client.find_agent_id("mail-prod-01") == "001"
    assert [method for method, *_ in mock_api.requests] == ["POST", "GET", "POST", "GET"]


def test_registry_transport_error_does_not_send(db, mock_api):
    mock_api.net_error = True
    scope = response_scope(incident_with_evidence(db), "block_ip")
    with pytest.raises(PlanUnavailable):
        prepare_route(scope)
    assert all(method != "PUT" for method, *_ in mock_api.requests)


def test_active_transport_is_not_retried_on_401(db, mock_api):
    route = prepare_route(response_scope(incident_with_evidence(db), "block_ip"))
    mock_api.ar_status = 401
    command = WAZUH_AR_COMMANDS["block_ip"][0]
    outcome = _send_saved(route, command, ["add", "192.0.2.10"])
    assert outcome["state"] == "delivery_unknown"
    assert sum(method == "PUT" for method, *_ in mock_api.requests) == 1


def test_missing_or_changed_saved_recipient_does_not_fall_back(db, mock_api):
    route = prepare_route(response_scope(incident_with_evidence(db), "block_ip"))
    mock_api.agents[0] = {"id": "001", "name": "different-host"}
    mock_api.agents.append({"id": "099", "name": "mail-prod-01"})
    outcome = _send_saved(route, WAZUH_AR_COMMANDS["block_ip"][0], ["add", "192.0.2.10"])
    assert outcome["state"] == "not_started"
    assert not any(method == "PUT" for method, *_ in mock_api.requests)


@pytest.mark.parametrize("items,total,failed,error,accepted", [
    (["001"], 1, 0, 0, True),
    ([], 1, 0, 0, False),
    (["002"], 1, 0, 0, False),
    (["001"], 1, 1, 2, False),
    (["001", "002"], 2, 0, 0, False),
])
def test_manager_receipt_must_explicitly_match_one_agent(items, total, failed, error, accepted):
    payload = {"error": error, "data": {
        "affected_items": items, "total_affected_items": total, "total_failed_items": failed,
    }}
    assert wazuh_api.manager_accepted(payload, "001") is accepted
