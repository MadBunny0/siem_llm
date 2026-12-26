"""Guarded-import escalation requires facts from the incident, not just a GLM verdict."""
import json

import httpx
import pytest
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Asset, CorrelationRule, Incident, ResponseAction, ResponsePlan
from app.services import llm
from tests.test_routes import API, client  # noqa: F401
from tests.test_verdict_guard import _wire

VALIDATION = "guarded_import_validation"
PERSISTENCE = "guarded_import_persistence"


def _seed(db, criticality="low", window=5):
    db.add_all([
        Asset(name="synthetic-import-a", type="application", criticality=criticality),
        Asset(name="synthetic-import-b", type="application", criticality="low"),
        CorrelationRule(
            name="guarded_import_outcomes", description="Guarded import results",
            conditions=[{"field": "event_type", "operator": "in", "value": [VALIDATION, PERSISTENCE]}],
            min_events=2, priority=9, time_window_minutes=window, is_active=True,
        ),
    ])
    db.commit()


def _alert(phase, label, minute, *, batch="example-batch", pipeline="example-import",
           host="a", outcome=None, count=3, text="Synthetic outcome; no inferred facts."):
    is_validation = phase == VALIDATION
    return {
        "id": "synthetic-import-" + label,
        "manager": {"name": "synthetic-ingress"},
        "timestamp": f"2026-01-01T10:{minute:02d}:00Z",
        "rule": {"level": 3, "groups": [phase], "description": "Synthetic import observation"},
        "agent": {"id": "001" if host == "a" else "002", "name": "synthetic-import-" + host},
        "data": {
            "srcip": "192.0.2.45",
            "import_pipeline": pipeline,
            "import_batch_id": batch,
            "confirmed_true_positive": True,  # An input marker is deliberately not proof.
            ("validation_result" if is_validation else "commit_result"):
                outcome or ("rejected" if is_validation else "committed"),
            ("invalid_rows" if is_validation else "written_rows"): count,
        },
        "full_log": text,
    }


def _provider(monkeypatch, engine, verdict="true_positive", *, variant=None, during=None, full=False):
    """full=True — инцидент не low: модель отвечает полным разбором прежних версий."""
    _wire(monkeypatch, engine, llm.analyze_incident)
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "ollama_model", "glm-4.6")
    monkeypatch.setattr(settings, "ollama_url", "https://api.z.ai/api/paas/v4")
    monkeypatch.setattr(settings, "llm_api_key", "synthetic-test-only-no-real-key")
    real_client = httpx.AsyncClient
    calls = []

    def route(request):
        assert request.url == httpx.URL("https://api.z.ai/api/paas/v4/chat/completions")
        assert request.headers["authorization"] == "Bearer synthetic-test-only-no-real-key"
        wire = json.loads(request.content)
        if full:
            # полный системный промпт и весь контекст инцидента, без выборки доказательств
            assert wire["messages"][0]["content"] == llm.SYSTEM_PROMPT
            assert json.loads(wire["messages"][1]["content"].split("\n", 1)[1])["severity"] == "high"
            payload = {
                "verdict": "True Positive", "summary": "Synthetic observation.",
                "command_explanation": ["Synthetic outcome; no inferred facts."],
                "suspicious_fragments": [], "possible_legitimate_indicators": [],
                "affected_entities": [], "missing_data": [], "process_tree": [],
                "recommendations": [], "recommended_action": "monitor",
                "category": "monitor", "confidence_percent": 50,
            }
            if during is not None:
                during()
            return httpx.Response(200, json={
                "model": "glm-4.6",
                "choices": [{"finish_reason": "stop", "message": {
                    "role": "assistant", "content": json.dumps(payload),
                }}],
            })
        packet = json.loads(wire["messages"][1]["content"].split("\n", 1)[1])
        offered = packet["events"]
        calls.append(offered)
        assert "confirmed_true_positive" not in wire["messages"][1]["content"]
        chosen = offered[-3:]
        refs = [
            {"event_id": row["event_id"], "kind": row["policy_fact"]["kind"]}
            for row in chosen if row.get("policy_fact")
        ]
        payload = {
            "review_focus": "data_validation",
            "evidence_event_ids": [row["event_id"] for row in chosen],
            "reported_cause": None,
            "verdict": verdict,
            "fact_refs": refs,
        }
        if variant == "single_fact":
            payload["fact_refs"] = refs[:1]
        elif variant == "unknown":
            payload["fact_refs"].append({"event_id": 999999, "kind": "validation_rejected"})
        elif variant == "wrong_kind":
            payload["fact_refs"][0]["kind"] = "batch_committed"
        elif variant == "missing":
            del payload["verdict"]
        if during is not None:
            during()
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


def _post(client, alert):
    result = client.post(f"{API}/ingest/wazuh", json=alert)
    assert result.status_code == 200, result.text
    return result.json()


def _get(client, path):
    result = client.get(path)
    assert result.status_code == 200, result.text
    return result.json()


def _detail_path(receipt):
    return f"{API}/incidents/{receipt['incident_id']}"


def _escalations(client, incident_id):
    return [
        row for row in _get(client, f"{API}/audit-logs")
        if row["event_type"] == "incident_severity_escalated" and row["incident_id"] == incident_id
    ]


def _assert_no_effects(db, wazuh, detail):
    assert detail["action_plans"] == []
    assert db.query(ResponsePlan).count() == db.query(ResponseAction).count() == 0
    assert not wazuh.requests


def test_guarded_import_promotes_once_and_keeps_numeric_risk_and_open_state(
    client, db_session, engine, monkeypatch, wazuh_mock,
):
    _seed(db_session)
    calls = _provider(monkeypatch, engine)
    first = _post(client, _alert(VALIDATION, "denied", 0))
    assert first["incident_id"] is None
    payload = _alert(PERSISTENCE, "committed", 1)
    second = _post(client, payload)
    ids = {first["event_id"], second["event_id"]}
    path = _detail_path(second)
    detail = _get(client, path)
    job = _get(client, path + f"/analysis-jobs/{second['analysis']['job_id']}")
    assert job["state"] == "completed"
    assert second["severity"] == "low" and detail["severity"] == "medium"
    assert detail["status"] in {"new", "in_progress"}
    assert detail["risk_score"] == second["risk_score"] < 40
    assert detail["severity_factors"]["computed_severity"] == "low"
    assert detail["severity_factors"]["risk"]["severity"] == "low"
    assessment = detail["analyses"][0]["response_raw"]["assessment"]
    assert assessment["source"] == "zai_evidence_v2"
    assert assessment["model_output"]["verdict"] == "true_positive"
    assert assessment["evidence_check"]["state"] == "confirmed"
    assert set(assessment["evidence_check"]["evidence_event_ids"]) == ids
    assert set(_get(client, path)["severity_factors"]["auto_decision"]["evidence_event_ids"]) == ids
    (entry,) = _escalations(client, second["incident_id"])
    assert (entry["details"]["from"], entry["details"]["to"]) == ("low", "medium")
    assert set(entry["details"]["evidence_event_ids"]) == ids
    assert len(calls) == 1

    assert _post(client, payload)["duplicate"] is True
    assert len(calls) == 1
    followup = _post(client, _alert(VALIDATION, "different-batch", 2, batch="another-batch"))
    assert followup["incident_id"] == second["incident_id"]
    assert followup["severity"] == "medium"
    updated = _get(client, path)
    assert updated["severity"] == "medium" and updated["severity_factors"]["computed_severity"] == "low"
    assert updated["risk_score"] < 40
    assert len(calls) == 1

    for _ in range(2):
        result = client.post(path + "/analyze", headers={"Idempotency-Key": "synthetic-repeat-analysis"})
        assert result.status_code == 200
        if _ == 0:
            manual_job = result.json()["job_id"]
        else:
            assert result.json()["job_id"] == manual_job
    assert len(calls) == 2
    assert len(_escalations(client, second["incident_id"])) == 1
    detail = _get(client, path)
    assert detail["severity"] == "medium" and detail["status"] in {"new", "in_progress"}
    _assert_no_effects(db_session, wazuh_mock, detail)


@pytest.mark.parametrize("case", [
    "different_batch", "different_pipeline", "different_asset", "validation_accepted",
    "not_committed", "reversed", "same_timestamp", "late_commit", "different_agent",
    "zero_written", "bool_count", "single_fact",
    "ambiguous", "pending", "false_positive", "valid_action", "unknown", "wrong_kind", "missing",
])
def test_guarded_import_does_not_escalate_without_exact_supported_true_positive(
    client, db_session, engine, monkeypatch, wazuh_mock, case,
):
    _seed(db_session, window=10 if case == "late_commit" else 5)
    _provider(
        monkeypatch, engine,
        verdict=case if case in {"pending", "false_positive", "valid_action"} else "true_positive",
        variant=case,
    )
    validation = _alert(VALIDATION, "validation", 2 if case == "reversed" else 0,
                        outcome="accepted" if case == "validation_accepted" else None,
                        count=0 if case == "validation_accepted" else 3)
    _post(client, validation)
    if case == "ambiguous":
        # Store a contradictory observation before allowing any automatic inference.
        monkeypatch.setattr(settings, "auto_analysis", False)
        _post(client, _alert(VALIDATION, "overruled", 1, outcome="accepted", count=0))
        monkeypatch.setattr(settings, "auto_analysis", True)
    minute = {"ambiguous": 2, "same_timestamp": 0, "late_commit": 7}.get(case, 1)
    payload = _alert(
        PERSISTENCE, "persistence", minute,
        batch="different-batch" if case == "different_batch" else "example-batch",
        pipeline="different-pipeline" if case == "different_pipeline" else "example-import",
        host="b" if case == "different_asset" else "a",
        outcome="aborted" if case == "not_committed" else None,
        count=0 if case in {"zero_written", "not_committed"} else True if case == "bool_count" else 3,
    )
    if case == "different_agent":
        payload["agent"]["id"] = "009"
    second = _post(client, payload)
    assert second["severity"] == "low"
    path = _detail_path(second)
    detail = _get(client, path)
    job = _get(client, path + f"/analysis-jobs/{second['analysis']['job_id']}")
    assert detail["severity"] == "low" and detail["status"] in {"new", "in_progress"}
    assert detail["risk_score"] == second["risk_score"] and not _escalations(client, second["incident_id"])
    if case in {"unknown", "wrong_kind", "missing"}:
        assert job["state"] == "failed" and detail["analyses"] == []
    else:
        assert job["state"] == "completed"
        assessment = detail["analyses"][0]["response_raw"]["assessment"]
        assert assessment["evidence_check"]["state"] in {"not_confirmed", "not_applicable"}
    _assert_no_effects(db_session, wazuh_mock, detail)


def test_guarded_import_never_promotes_an_already_higher_incident(
    client, db_session, engine, monkeypatch, wazuh_mock,
):
    _seed(db_session, criticality="high")
    _provider(monkeypatch, engine, full=True)
    _post(client, _alert(VALIDATION, "denied", 0))
    receipt = _post(client, _alert(PERSISTENCE, "committed", 1))
    assert receipt["severity"] == "high"
    path = _detail_path(receipt)
    response = client.post(path + "/analyze")
    assert response.status_code == 200
    assert _get(client, path + f"/analysis-jobs/{response.json()['job_id']}")["state"] == "completed"
    detail = _get(client, path)
    assert detail["severity"] == "high" and detail["risk_score"] == receipt["risk_score"]
    assert detail["status"] != "closed"
    assert not _escalations(client, receipt["incident_id"])
    # не low — полный разбор с проверкой DVE, без автоповышения и решения системы
    raw = detail["analyses"][0]["response_raw"]
    assert "assessment" not in raw and "auto_decision" not in raw
    assert raw["recommendation"]["verdict"] == "True Positive"
    assert raw["results"][0]["execution"]["mode"] == "manual_run"
    _assert_no_effects(db_session, wazuh_mock, detail)


def test_guarded_import_close_during_inference_cannot_reopen_or_escalate(
    client, db_session, engine, monkeypatch, wazuh_mock,
):
    _seed(db_session)

    def close_incident():
        with Session(engine) as session:
            incident = session.query(Incident).one()
            incident.status = "closed"
            session.commit()

    calls = _provider(monkeypatch, engine, during=close_incident)
    _post(client, _alert(VALIDATION, "denied", 0))
    receipt = _post(client, _alert(PERSISTENCE, "committed", 1))
    path = _detail_path(receipt)
    detail = _get(client, path)
    job = _get(client, path + f"/analysis-jobs/{receipt['analysis']['job_id']}")
    assert len(calls) == 1 and job["state"] == "failed"
    assert detail["severity"] == "low" and detail["status"] == "closed"
    assert detail["analyses"] == []
    assert not _escalations(client, receipt["incident_id"])
    _assert_no_effects(db_session, wazuh_mock, detail)


def test_guarded_import_two_completed_inferences_publish_at_most_one_promotion(
    client, db_session, engine, monkeypatch, wazuh_mock,
):
    import asyncio
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from app.services import auto_analysis

    _seed(db_session)
    calls = _provider(monkeypatch, engine)
    monkeypatch.setattr(settings, "auto_analysis", False)
    _post(client, _alert(VALIDATION, "denied", 0))
    receipt = _post(client, _alert(PERSISTENCE, "committed", 1))
    incident_id = receipt["incident_id"]
    barrier = Barrier(2, timeout=10)

    async def simultaneous_reply(context):
        result = await llm.analyze_incident(context)
        # Both workers have released their initial snapshot and already received
        # a valid model result before either attempts the incident write lock.
        barrier.wait()
        return result

    monkeypatch.setattr(auto_analysis, "analyze_incident", simultaneous_reply)

    def worker():
        with Session(engine) as db:
            incident = db.get(Incident, incident_id)
            result = asyncio.run(auto_analysis._run_incident_analysis(db, incident, "auto_analysis"))
            db.commit()
            return result

    with ThreadPoolExecutor(max_workers=2) as pool:
        runs = [pool.submit(worker) for _ in range(2)]
        replies = [run.result(timeout=15) for run in runs]
    assert len(calls) == 2
    assert sum("analysis_id" in reply for reply in replies) == 1
    assert sum(reply.get("skipped") == "incident_status_changed" for reply in replies) == 1
    detail = _get(client, _detail_path(receipt))
    assert len(detail["analyses"]) == 1 and detail["severity"] == "medium"
    assert len(_escalations(client, incident_id)) == 1
    _assert_no_effects(db_session, wazuh_mock, detail)
