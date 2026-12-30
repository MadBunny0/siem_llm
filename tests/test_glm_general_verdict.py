"""GLM verdicts on ordinary incidents: concrete and advisory, never an automatic decision."""
import json

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.models import Analysis, ResponseAction, ResponsePlan
from app.services import llm
from app.services.llm_contract import LLMResponseValidationError, parse_evidence_selection
from tests.test_routes import (  # noqa: F401
    API, _low_alert, _seed_low_rule, client, make_alert, seed_rule,
)

REASON = "В записи зафиксирован запрос с вредоносной полезной нагрузкой."
CASES = [
    ("true_positive", "True Positive"),
    ("false_positive", "False Positive"),
    ("valid_action", "False Positive"),
    ("pending", "Pending"),
]


def _zai(monkeypatch, engine, *, verdict, reason=REASON, capture=None):
    """The real pipeline up to the model; only the Z.AI transport is replaced."""
    monkeypatch.setattr(settings, "auto_analysis", True)
    monkeypatch.setattr(settings, "auto_analysis_levels", "low")
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "ollama_model", "glm-4.6")
    monkeypatch.setattr(settings, "ollama_url", "https://api.z.ai/api/paas/v4")
    monkeypatch.setattr(settings, "llm_api_key", "synthetic-test-only-no-real-key")
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))
    real_client = httpx.AsyncClient

    def route(request):
        wire = json.loads(request.content)
        packet = json.loads(wire["messages"][1]["content"].split("\n", 1)[1])
        if capture is not None:
            capture.append((wire["messages"][0]["content"], packet))
        payload = {
            "review_focus": "endpoint", "evidence_event_ids": [row["event_id"] for row in packet["events"]],
            "reported_cause": None, "verdict": verdict, "fact_refs": [],
        }
        if reason is not None:
            payload["verdict_reason"] = reason
        return httpx.Response(200, json={
            "model": "glm-4.6",
            "choices": [{"finish_reason": "stop", "message": {
                "role": "assistant", "content": json.dumps(payload),
            }}],
        })

    monkeypatch.setattr(llm.httpx, "AsyncClient", lambda **kw: real_client(
        transport=httpx.MockTransport(route), **kw,
    ))


@pytest.mark.parametrize("verdict,expected", CASES)
def test_ordinary_incident_shows_the_model_verdict_without_automatic_decision(
    client, db_session, engine, monkeypatch, wazuh_mock, verdict, expected,
):
    _seed_low_rule(db_session)
    captured = []
    _zai(monkeypatch, engine, verdict=verdict, capture=captured)
    result = client.post(f"{API}/ingest/wazuh", json=_low_alert(data={"srcip": "192.0.2.77"}))
    assert result.status_code == 200
    incident_id = result.json()["incident_id"]
    path = f"{API}/incidents/{incident_id}"
    detail = client.get(path).json()
    assert detail["status"] == "in_progress" and detail["severity"] == "low"
    assert detail["action_plans"] == []

    raw = detail["analyses"][0]["response_raw"]
    assert raw["recommendation"]["verdict"] == expected
    assert raw["recommendation"]["recommended_action"] is None and raw["results"] == []
    model = raw["assessment"]["model_output"]
    assert model["verdict"] == verdict and model["verdict_reason"] == REASON
    # The import escalation rule does not judge ordinary incidents.
    assert raw["assessment"]["evidence_check"]["state"] == "not_applicable"
    assert raw["auto_decision"]["reason"] == "independent_authorization_missing"
    assert raw["auto_decision"]["verdict"] == "Pending"
    explanation = db_session.scalar(select(Analysis.explanation).where(Analysis.incident_id == incident_id))
    if verdict == "pending":
        assert explanation.startswith("Модель выбрала фокус и события")
    else:
        assert explanation == f"{expected}. {REASON}"
    summary = db_session.scalar(select(Analysis.description).where(Analysis.incident_id == incident_id))
    if verdict == "pending":
        # без вердикта оператору нужна подсказка, что сверить
        assert summary.startswith("Фокус проверки:")
    else:
        assert summary == f"Вердикт: {expected}. {REASON}"
    assert db_session.query(ResponsePlan).count() == db_session.query(ResponseAction).count() == 0
    assert not wazuh_mock.requests

    system_prompt, packet = captured[0]
    assert "true_positive —" in system_prompt and "не отвечай pending" in system_prompt
    assert "verdict_reason" in system_prompt
    row = packet["events"][-1]
    assert row["src_ip"] == "192.0.2.77" and row["source_zone"] == {
        "type": "external", "name": None,
    }


def _zai_full(monkeypatch, engine, *, capture=None):
    """The real pipeline for a non-low incident; only the Z.AI transport is replaced."""
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "ollama_model", "glm-4.6")
    monkeypatch.setattr(settings, "ollama_url", "https://api.z.ai/api/paas/v4")
    monkeypatch.setattr(settings, "llm_api_key", "synthetic-test-only-no-real-key")
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))
    real_client = httpx.AsyncClient
    calls = []

    def route(request):
        wire = json.loads(request.content)
        context = json.loads(wire["messages"][1]["content"].split("\n", 1)[1])
        if capture is not None:
            capture.append((wire["messages"][0]["content"], context, wire))
        calls.append(request)
        payload = {
            "verdict": "True Positive",
            "summary": "С 192.0.2.10 выполнялись неудачные попытки входа для root; успешный вход в данных отсутствует.",
            "command_explanation": ["Событие 1: `Failed password` — отказ пароля при входе по SSH."],
            "suspicious_fragments": ["Цель — привилегированная учётная запись root."],
            "possible_legitimate_indicators": ["Ошибка пользователя при вводе пароля."],
            "affected_entities": ["192.0.2.10", "root"],
            "missing_data": ["Успешные входы после серии неудач."],
            "process_tree": [], "recommendations": ["Проверить историю входов root за 24 ч."],
            "recommended_action": "monitor", "category": "brute_force", "confidence_percent": 70,
        }
        return httpx.Response(200, json={
            "model": "glm-4.6",
            "choices": [{"finish_reason": "stop", "message": {
                "role": "assistant", "content": json.dumps(payload),
            }}],
        })

    monkeypatch.setattr(llm.httpx, "AsyncClient", lambda **kw: real_client(
        transport=httpx.MockTransport(route), **kw,
    ))
    return calls


def test_only_low_incidents_request_evidence_selection(monkeypatch):
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "ollama_model", "glm-4.6")
    assert [llm._evidence_request({"severity": level}) for level in ("low", "medium", "high", "critical")] == [
        True, False, False, False,
    ]
    # локальная модель — то же разделение: выборка доказательств только для low
    monkeypatch.setattr(settings, "llm_provider", "ollama")
    assert [llm._evidence_request({"severity": level}) for level in ("low", "medium", "high", "critical")] == [
        True, False, False, False,
    ]


def test_non_low_incident_gets_the_full_analysis_without_evidence_or_escalation(
    client, db_session, engine, monkeypatch, wazuh_mock,
):
    """Medium/high/critical — разбор прежних версий: полный промпт и контекст,
    вердикт, разбор команд, рекомендации и DVE по каждому действию."""
    seed_rule(db_session)
    captured = []
    calls = _zai_full(monkeypatch, engine, capture=captured)
    incident_id = client.post(f"{API}/ingest/wazuh", json=make_alert()).json()["incident_id"]
    path = f"{API}/incidents/{incident_id}"
    assert client.get(path).json()["severity"] == "high"
    response = client.post(path + "/analyze")
    assert response.status_code == 200
    assert client.get(path + f"/analysis-jobs/{response.json()['job_id']}").json()["state"] == "completed"
    assert len(calls) == 1

    system_prompt, context, wire = captured[0]
    assert system_prompt == llm.SYSTEM_PROMPT
    assert context["severity"] == "high" and context["events"][0]["ecs"]["full_log"] == "Failed password"
    assert "reported_cause_candidates" not in wire["messages"][1]["content"]

    detail = client.get(path).json()
    raw = detail["analyses"][0]["response_raw"]
    assert "assessment" not in raw and "auto_decision" not in raw
    recommendation = raw["recommendation"]
    assert recommendation["verdict"] == "True Positive"
    assert recommendation["summary"].startswith("С 192.0.2.10")
    assert recommendation["command_explanation"] and recommendation["recommendations"]
    assert recommendation["recommended_action"] == "monitor"
    assert [result["action"] for result in raw["results"]] == ["monitor"]
    assert raw["results"][0]["validation"]["approved"] is True
    assert raw["results"][0]["execution"]["mode"] == "manual_run"
    assert raw["results"][0]["execution"]["executed"] is False
    assert detail["severity"] == "high" and detail["status"] == "in_progress"
    assert not [
        row for row in client.get(f"{API}/audit-logs").json()
        if row["event_type"] == "incident_severity_escalated" and row["incident_id"] == incident_id
    ]
    assert db_session.query(ResponsePlan).count() == db_session.query(ResponseAction).count() == 0
    assert not wazuh_mock.requests


def test_verdict_reason_is_optional_and_always_bounded_text():
    base = {"review_focus": "endpoint", "evidence_event_ids": [7], "reported_cause": None,
            "verdict": "true_positive", "fact_refs": []}
    offered = {7: "validation_rejected"}
    missing = parse_evidence_selection(json.dumps(base), [7], {7: "log line"}, offered_facts=offered)
    assert "verdict_reason" not in missing and missing["verdict"] == "true_positive"
    kept = parse_evidence_selection(
        json.dumps({**base, "verdict_reason": f"  {REASON}  "}), [7], {7: "log line"}, offered_facts=offered,
    )
    assert kept["verdict_reason"] == REASON
    for bad in ("x" * 401, 5, ["text"], ""):
        with pytest.raises(LLMResponseValidationError):
            parse_evidence_selection(
                json.dumps({**base, "verdict_reason": bad}), [7], {7: "log line"}, offered_facts=offered,
            )
    with pytest.raises(LLMResponseValidationError):
        parse_evidence_selection(
            json.dumps({**base, "unrequested_field": "x"}), [7], {7: "log line"}, offered_facts=offered,
        )


def test_replay_stores_source_check_separately_from_full_glm_verdict(
    client, db_session, engine, monkeypatch, wazuh_mock,
):
    from app.models import Event

    seed_rule(db_session)
    captures = []
    calls = _zai_full(monkeypatch, engine, capture=captures)
    alert = {
        **make_alert(), "query": "http.response.status_code: 415",
        "source_event": {"http": {"response": {"status_code": 415}}},
        "note": "opaque-internal-note", "full_log": "opaque-internal-log", "severity": "medium", "risk_score": 23,
    }
    incident_id = client.post(f"{API}/ingest/wazuh", json=alert).json()["incident_id"]
    path = f"{API}/incidents/{incident_id}"
    event = db_session.scalar(select(Event).where(Event.raw_message == alert["full_log"]))
    assert event.raw_data["note"] == alert["note"]
    response = client.post(path + "/analyze")
    assert response.status_code == 200
    assert client.get(path + f"/analysis-jobs/{response.json()['job_id']}").json()["state"] == "completed"
    assert len(calls) == 1
    assert "opaque-internal" not in repr(captures)
    stored = client.get(path).json()["analyses"][0]["response_raw"]["recommendation"]
    assert stored["source_alert_evidence"] == [{
        "event_id": event.id, "state": "matched",
        "matches": [{"predicate": alert["query"], "field_path": "http.response.status_code",
                     "quote": "415", "operator": "equals"}],
    }]
    assert stored["verdict"] == "True Positive"
    assert not wazuh_mock.requests
