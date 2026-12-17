"""Contract, mocked Ollama transport and advisory-only API/queue regression."""
import asyncio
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


_QUEUE_CASES = [
    ("valid", None),
    ("unknown_id", "invalid_model_response"),
    ("invented_quote", "invalid_model_response"),
    ("malformed", "invalid_model_response"),
    ("truncated", "invalid_model_response"),
    ("timeout", "model_response_timeout"),
]


@pytest.mark.parametrize("backend,mode,reason", [
    *((backend, mode, reason) for backend in ("ollama", "zai") for mode, reason in _QUEUE_CASES),
    ("zai", "wrong_model", "invalid_model_response"),
    ("zai", "tool_calls", "invalid_model_response"),
    ("zai", "redirect", "model_provider_error"),
    ("zai", "rate_limited", "model_provider_error"),
])
def test_evidence_queue_fail_closed_or_advisory(
    client, db_session, engine, monkeypatch, wazuh_mock, backend, mode, reason,
):
    _seed_low_rule(db_session)
    _wire(monkeypatch, engine, llm.analyze_incident)
    zai = backend == "zai"
    if zai:
        monkeypatch.setattr(settings, "llm_provider", "openai")
        monkeypatch.setattr(settings, "ollama_model", "glm-4.6")
        monkeypatch.setattr(settings, "ollama_url", "https://api.z.ai/api/paas/v4")
        monkeypatch.setattr(settings, "llm_api_key", "synthetic-transport-test-key")
    else:
        monkeypatch.setattr(settings, "llm_provider", "ollama")
    model_marker = "synthetic-model-text-must-not-leak"
    ecs_marker = "synthetic-ecs-field-not-for-provider"
    calls = []
    real_client = httpx.AsyncClient

    def fake_provider(request):
        payload = json.loads(request.content)
        assert TEXT in payload["messages"][1]["content"]
        packet = json.loads(payload["messages"][1]["content"].split("\n", 1)[1])
        (event,) = packet["events"]
        event_id = event["event_id"]
        calls.append((event_id, str(request.url)))
        assert ecs_marker not in payload["messages"][1]["content"]
        if zai:
            assert request.url == httpx.URL("https://api.z.ai/api/paas/v4/chat/completions")
            assert request.headers["Authorization"] == "Bearer synthetic-transport-test-key"
            assert payload["model"] == "glm-4.6"
            assert payload["response_format"] == {"type": "json_object"}
            assert payload["thinking"] == {"type": "disabled"}
            assert payload["max_tokens"] <= 256 and "tools" not in payload and "format" not in payload
            assert set(packet) == {"events", "reported_cause_candidates"}
            assert packet["reported_cause_candidates"] == [{"event_id": event_id, "quote": QUOTE, "candidate_index": 1}]
        else:
            assert request.url.path.endswith("/api/chat")
            assert payload["format"]["properties"]["evidence_event_ids"]["items"]["enum"] == [event_id]
        if mode == "timeout":
            raise httpx.ReadTimeout(model_marker, request=request)
        if mode == "redirect":
            return httpx.Response(307, headers={"Location": "https://must-not-follow.invalid"})
        if mode == "rate_limited":
            return httpx.Response(429, json={"error": model_marker})
        value = compact([event_id], 1 if zai else {"event_id": event_id, "quote": QUOTE})
        if mode == "unknown_id":
            value = compact([event_id + 1])
        elif mode == "invented_quote":
            # This is physically in the provider reply; GLM must select an index.
            value["reported_cause"] = {"event_id": event_id, "quote": model_marker}
        if zai:
            value.update(verdict="pending", fact_refs=[])
        content = model_marker if mode == "malformed" else json.dumps(value)
        finish = "length" if mode == "truncated" else "stop"
        if zai:
            message = {"role": "assistant", "content": content}
            if mode == "tool_calls":
                message["tool_calls"] = [{"id": "synthetic-prohibited-tool-request"}]
            return httpx.Response(200, json={
                "model": "other-model" if mode == "wrong_model" else "glm-4.6",
                "choices": [{"finish_reason": finish, "message": message}],
            })
        return httpx.Response(200, json={
            "done": True, "done_reason": finish, "message": {"content": content},
        })

    monkeypatch.setattr(llm.httpx, "AsyncClient", lambda **kw: real_client(
        transport=httpx.MockTransport(fake_provider), **kw,
    ))
    alert = _low_alert()
    alert["full_log"] = TEXT
    alert.setdefault("data", {})["qa_marker"] = ecs_marker
    result = client.post(f"{API}/ingest/wazuh", json=alert)
    assert result.status_code == 200
    receipt = result.json()
    path = f"{API}/incidents/{receipt['incident_id']}"
    detail = client.get(path).json()
    job = client.get(path + f"/analysis-jobs/{receipt['analysis']['job_id']}").json()
    logs = client.get(f"{API}/audit-logs").json()
    (call,) = calls
    event_id = call[0]
    assert detail["severity"] == receipt["severity"] and detail["risk_score"] == receipt["risk_score"]
    assert detail["action_plans"] == []
    assert detail["source_reported_cause"] == {"event_id": event_id, "quote": QUOTE}
    assert db_session.query(ResponsePlan).count() == db_session.query(ResponseAction).count() == 0
    assert not wazuh_mock.requests
    if reason:
        assert detail["status"] == "new" and detail["analyses"] == []
        assert job["state"] == "failed" and job["analysis_id"] is None
        assert db_session.query(Analysis).count() == 0
        error = next(row["details"] for row in logs if row["event_type"] == "llm_analysis_failed")
        assert error["display_mode"] == "source_evidence_only" and error["reason"] == reason
        assert model_marker not in repr((logs, job, detail))
        assert "synthetic-transport-test-key" not in repr((logs, job, detail))
        if mode in {"redirect", "rate_limited"}:
            assert error["http_status"] == {"redirect": 307, "rate_limited": 429}[mode]
    else:
        assert detail["status"] == "in_progress" and job["state"] == "completed"
        assert job["analysis_id"] == detail["analyses"][0]["id"]
        raw = detail["analyses"][0]["response_raw"]
        assert raw["assessment"]["source"] == ("zai_evidence_v2" if zai else "ollama_evidence_v1")
        expected = compact([event_id], {"event_id": event_id, "quote": QUOTE})
        if zai:
            expected.update(verdict="pending", fact_refs=[])
            assert raw["assessment"]["evidence_check"]["state"] == "not_applicable"
        assert raw["assessment"]["model_output"] == expected
        assert raw["assessment"]["evidence"][0]["message"] == TEXT
        assert raw["assessment"]["source_reported_cause"] == detail["source_reported_cause"]
        assert raw["auto_decision"]["reason"] == "independent_authorization_missing"
        assert raw["recommendation"]["verdict"] == "Pending"
        assert raw["recommendation"]["recommended_action"] is None
        assert raw["results"] == []


@pytest.mark.parametrize("base,key", [
    ("https://api.z.ai.evil.invalid/api/paas/v4", "synthetic-key"),
    ("https://api.z.ai:444/api/paas/v4", "synthetic-key"),
    ("https://api.z.ai/api/coding/paas/v4", "synthetic-key"),
    ("https://api.z.ai/api/paas/v4?forged=1", "synthetic-key"),
    ("http://api.z.ai/api/paas/v4", "synthetic-key"),
    ("https://api.z.ai/api/paas/v4", ""),
])
def test_glm_aborts_before_connecting_without_matching_endpoint_and_key(monkeypatch, base, key):
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "ollama_model", "glm-4.6")
    monkeypatch.setattr(settings, "ollama_url", base)
    monkeypatch.setattr(settings, "llm_api_key", key)

    def blocked(*args, **kwargs):
        pytest.fail("No outgoing request expected for rejected provider settings")

    monkeypatch.setattr(llm.httpx, "AsyncClient", blocked)
    with pytest.raises(RuntimeError, match="standard API endpoint"):
        asyncio.run(llm.analyze_incident({"events": [{"id": 51, "message": TEXT}]}))


@pytest.mark.parametrize("index", [True, 0, -1, 2, "1", {"event_id": 51, "quote": QUOTE}])
def test_glm_rejects_invalid_reported_cause_index(index):
    with pytest.raises(LLMResponseValidationError):
        parse_evidence_selection(json.dumps(compact(cause=index)), [51], {51: TEXT},
                                 indexed_causes=[{"event_id": 51, "quote": QUOTE}])


def test_glm_cause_index_must_belong_to_selected_event():
    with pytest.raises(LLMResponseValidationError):
        parse_evidence_selection(json.dumps(compact([52], cause=1)), [51, 52], {51: TEXT},
                                 indexed_causes=[{"event_id": 51, "quote": QUOTE}])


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
