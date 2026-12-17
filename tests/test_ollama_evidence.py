"""Contract, mocked Ollama transport and advisory-only API/queue regression."""
import json

import httpx
import pytest

from app.config import settings
from app.models import Analysis, ResponseAction, ResponsePlan
from app.services import llm
from app.services.llm_contract import (
    LLMResponseValidationError,
    ollama_evidence_schema,
    parse_evidence_selection,
)
from tests.test_routes import API, _low_alert, _seed_low_rule, client  # noqa: F401
from tests.test_verdict_guard import _wire


QUOTE = "reason: scheduled maintenance"
TEXT = f"Synthetic logger: {QUOTE}; source reported no conclusion."
FOCUS = "routine_change"


def compact(ids=(51,), cause=None):
    return {"review_focus": FOCUS, "evidence_event_ids": list(ids), "reported_cause": cause}


def test_evidence_selection_exact_reported_quote():
    value = compact(cause={"event_id": 51, "quote": QUOTE})
    assert parse_evidence_selection(json.dumps(value), [51, 52], {51: TEXT}) == value
    assert parse_evidence_selection(json.dumps(compact()), [51]) == compact()
    schema = ollama_evidence_schema([51, 52])
    assert set(schema["required"]) == set(value)
    assert schema["additionalProperties"] is False
    ids = schema["properties"]["evidence_event_ids"]
    assert ids["items"]["enum"] == [51, 52]
    assert ids["minItems"] == 1 and 2 <= ids["maxItems"] <= 3


@pytest.mark.parametrize("value", [
    {k: v for k, v in compact().items() if k != "reported_cause"},
    compact([True]), compact([51, 51]), compact([99]), compact([]),
    {**compact(), "review_focus": "unlock"},
    {**compact(), "recommended_action": "monitor"},
    compact(cause={"event_id": 51, "quote": "Reason: scheduled maintenance"}),
    compact(cause={"event_id": 52, "quote": QUOTE}),
    compact(cause={"event_id": 51, "quote": QUOTE, "certainty": True}),
    compact(cause={"event_id": True, "quote": QUOTE}),
    compact(cause={"event_id": 51, "quote": "change"}),
    compact(cause={"event_id": 51, "quote": "Synthetic logger"}),
    compact(cause={"event_id": 51, "quote": " " * 8}),
    compact(cause={"event_id": 51, "quote": "X" * 161}),
    '{"review_focus":"routine_change","evidence_event_ids":[51],"reported_cause":',
    '{"review_focus":"routine_change","evidence_event_ids":[51],"reported_cause":null,"reported_cause":null}',
    '{"review_focus":"routine_change","evidence_event_ids":[51],"reported_cause":{"event_id":51,"quote":"reported change window","quote":"reported change window"}}',
], ids=[str(i) for i in range(18)])
def test_evidence_selection_rejects_unsupported_model_assertions(value):
    messages = {51: TEXT + " " * 9 + "X" * 161, 52: QUOTE}
    with pytest.raises(LLMResponseValidationError):
        parse_evidence_selection(value if isinstance(value, str) else json.dumps(value), [51, 52], messages)


@pytest.mark.parametrize("mode,reason", [
    ("valid", None),
    ("unknown_id", "invalid_model_response"),
    ("invented_quote", "invalid_model_response"),
    ("malformed", "invalid_model_response"),
    ("truncated", "invalid_model_response"),
    ("timeout", "model_response_timeout"),
])
def test_evidence_queue_fail_closed_or_advisory(
    client, db_session, engine, monkeypatch, wazuh_mock, mode, reason,
):
    _seed_low_rule(db_session)
    _wire(monkeypatch, engine, llm.analyze_incident)
    monkeypatch.setattr(settings, "llm_provider", "ollama")
    model_marker = "synthetic-model-text-must-not-leak"
    calls = []
    real_client = httpx.AsyncClient

    def fake_provider(request):
        payload = json.loads(request.content)
        assert request.url.path.endswith("/api/chat")
        schema = payload["format"]
        (event_id,) = schema["properties"]["evidence_event_ids"]["items"]["enum"]
        assert TEXT in payload["messages"][1]["content"]
        calls.append(event_id)
        if mode == "timeout":
            raise httpx.ReadTimeout(model_marker, request=request)
        value = compact([event_id], {"event_id": event_id, "quote": QUOTE})
        if mode == "unknown_id":
            value = compact([event_id + 1])
        elif mode == "invented_quote":
            value["reported_cause"]["quote"] = model_marker
        return httpx.Response(200, json={
            "done": True, "done_reason": "length" if mode == "truncated" else "stop",
            "message": {"content": model_marker if mode == "malformed" else json.dumps(value)},
        })

    monkeypatch.setattr(llm.httpx, "AsyncClient", lambda **kw: real_client(
        transport=httpx.MockTransport(fake_provider), **kw,
    ))
    alert = _low_alert()
    alert["full_log"] = TEXT
    result = client.post(f"{API}/ingest/wazuh", json=alert)
    assert result.status_code == 200
    receipt = result.json()
    path = f"{API}/incidents/{receipt['incident_id']}"
    detail = client.get(path).json()
    job = client.get(path + f"/analysis-jobs/{receipt['analysis']['job_id']}").json()
    logs = client.get(f"{API}/audit-logs").json()
    assert len(calls) == 1
    assert detail["severity"] == receipt["severity"] and detail["risk_score"] == receipt["risk_score"]
    assert detail["action_plans"] == []
    assert detail["source_reported_cause"] == {"event_id": calls[0], "quote": QUOTE}
    assert db_session.query(ResponsePlan).count() == db_session.query(ResponseAction).count() == 0
    assert not wazuh_mock.requests
    if reason:
        assert detail["status"] == "new" and detail["analyses"] == []
        assert job["state"] == "failed" and job["analysis_id"] is None
        assert db_session.query(Analysis).count() == 0
        error = next(row["details"] for row in logs if row["event_type"] == "llm_analysis_failed")
        assert error["display_mode"] == "source_evidence_only" and error["reason"] == reason
        assert model_marker not in repr((logs, job, detail))
    else:
        assert detail["status"] == "in_progress" and job["state"] == "completed"
        assert job["analysis_id"] == detail["analyses"][0]["id"]
        raw = detail["analyses"][0]["response_raw"]
        assert raw["assessment"]["source"] == "ollama_evidence_v1"
        assert raw["assessment"]["model_output"] == compact(calls, {"event_id": calls[0], "quote": QUOTE})
        assert raw["assessment"]["evidence"][0]["message"] == TEXT
        assert raw["assessment"]["source_reported_cause"] == detail["source_reported_cause"]
        assert raw["auto_decision"]["reason"] == "independent_authorization_missing"
        assert raw["recommendation"]["verdict"] == "Pending"
        assert raw["recommendation"]["recommended_action"] is None
        assert raw["results"] == []


def test_openai_transport_is_advisory_but_legacy_record_stays_readable(
    client, db_session, engine, monkeypatch, wazuh_mock,
):
    from app.models import Incident
    from tests.test_llm import modern_result

    _seed_low_rule(db_session)
    _wire(monkeypatch, engine, llm.analyze_incident)
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "llm_api_key", "synthetic-transport-key")
    real_client = httpx.AsyncClient
    calls = []

    def fake_provider(request):
        assert request.url.path.endswith("/chat/completions")
        assert "format" not in json.loads(request.content)
        assert request.headers["authorization"] == "Bearer synthetic-transport-key"
        calls.append(True)
        value = modern_result(verdict="True Positive", recommended_action="block_ip", category="malware")
        return httpx.Response(200, json={
            "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(value)}}],
        })

    monkeypatch.setattr(llm.httpx, "AsyncClient", lambda **kw: real_client(
        transport=httpx.MockTransport(fake_provider), **kw,
    ))
    historical = Incident(title="Historical synthetic incident", description="Legacy fixture", severity="low")
    db_session.add(historical)
    db_session.flush()
    prior = Analysis(incident_id=historical.id, model="legacy-test", prompt="Synthetic", description="Legacy fixture", response_raw={
        "recommendation": {"verdict": "True Positive", "recommended_action": "monitor"}, "results": [],
    })
    db_session.add(prior)
    db_session.commit()
    assert client.get(f"{API}/incidents/{historical.id}").json()["analyses"][0]["response_raw"] == prior.response_raw

    result = client.post(f"{API}/ingest/wazuh", json=_low_alert())
    assert result.status_code == 200
    receipt = result.json()
    detail = client.get(f"{API}/incidents/{receipt['incident_id']}").json()
    assert calls == [True]
    assert detail["severity"] == receipt["severity"] and detail["risk_score"] == receipt["risk_score"]
    assert detail["attack_type"] != "malware"
    assert detail["status"] == "in_progress" and detail["action_plans"] == []
    raw = detail["analyses"][0]["response_raw"]
    assert raw["assessment"]["source"] == "unverified_provider_v1"
    assert raw["recommendation"]["verdict"] == "Pending"
    assert raw["recommendation"]["recommended_action"] is None
    assert raw["results"] == []
    assert db_session.query(ResponsePlan).count() == db_session.query(ResponseAction).count() == 0
    assert not wazuh_mock.requests


@pytest.mark.parametrize("message, expected", [
    ("Импорт отклонён из-за пустого поля версии.", "из-за пустого поля версии"),
    ("Синхронизация остановилась. Уровень задан из-за влияния на сервис.", None),
    ("Повторы наблюдались после паузы обработчика. Исход неизвестен.", None),
    ("В черновике есть гипотеза: экспорт отменён из-за заполненного диска.", None),
    ("Экспорт отменён не из-за заполненного диска.", None),
    ("Причина: неизвестна.", None),
    ("Экспорт отменён из-за заполненного диска. Экспорт отменён из-за отсутствия каталога.", None),
])
def test_source_cause_does_not_invent_causality(message, expected):
    from types import SimpleNamespace
    from app.services.llm_contract import incident_source_cause

    trigger = SimpleNamespace(id=71, raw_message=message)
    incidental = SimpleNamespace(id=70, raw_message="Экспорт прерван из-за незакрытого окна.")
    result = incident_source_cause([incidental, trigger], {"formation_anchor_event_id": 71})
    assert result == ({"event_id": 71, "quote": expected} if expected else None)
    assert incident_source_cause([incidental, trigger], None) is None
