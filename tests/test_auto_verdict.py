"""Automatic decision safety via the real incident API and fake LLM."""

import pytest
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.models import Analysis, Incident, ResponseAction
from tests.test_routes import API, _low_alert, _seed_low_rule, client  # noqa: F401


def recommendation(verdict, action):
    response = {
        "description": "Синтетическое событие", "attack_type": "scan",
        "explanation": "Тестовый ответ", "recommended_action": action,
    }
    if verdict is not None:
        response["verdict"] = verdict
    return response


@pytest.fixture
def auto_analysis(client, engine, monkeypatch, wazuh_mock):
    monkeypatch.setattr(settings, "auto_analysis", True)
    monkeypatch.setattr(settings, "auto_close_levels", "low")
    monkeypatch.setattr(settings, "auto_analysis_levels", "low")
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))
    return wazuh_mock


@pytest.mark.parametrize(
    "verdict,action,status,severity,decision",
    [
        ("True Positive", "monitor", "in_progress", "low", "independent_authorization_missing"),
        ("True Positive", "valid_action", "in_progress", "low", "independent_authorization_missing"),
        ("False Positive", "monitor", "in_progress", "low", "independent_authorization_missing"),
        (None, "valid_action", "in_progress", "low", "independent_authorization_missing"),
        ("Pending", "valid_action", "in_progress", "low", "independent_authorization_missing"),
        ("False Positive", "valid_action", "in_progress", "low", "independent_authorization_missing"),
        ("Pending", "monitor", "in_progress", "low", "independent_authorization_missing"),
        ("Unknown", "monitor", "in_progress", "low", "independent_authorization_missing"),
        (None, "monitor", "in_progress", "low", "independent_authorization_missing"),
        (None, "valid_action, monitor", "in_progress", "low", "independent_authorization_missing"),
    ],
)
def test_low_automatic_verdict(
    client, db_session, auto_analysis, monkeypatch, verdict, action, status, severity, decision,
):
    _seed_low_rule(db_session)

    async def fake_llm(context):
        return recommendation(verdict, action)

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_llm)
    response = client.post(f"{API}/ingest/wazuh", json=_low_alert())
    assert response.status_code == 200
    incident_id = response.json()["incident_id"]
    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert detail["status"] == status
    assert detail["severity"] == severity
    saved = db_session.query(Analysis).filter_by(incident_id=incident_id).one().response_raw
    assert bool(saved.get("auto_closed")) is (status == "closed")
    assert saved["auto_decision"]["reason"] == decision
    assert saved["auto_decision"]["detail"]
    assert saved["recommendation"]["verdict"] == "Pending"
    assert saved["recommendation"]["recommended_action"] is None
    assert saved["results"] == []
    logs = client.get(f"{API}/audit-logs").json()
    assert not any(row["event_type"] == "incident_severity_escalated" and
                   row["incident_id"] == incident_id for row in logs)
    assert db_session.query(ResponseAction).count() == 0
    assert not auto_analysis.requests


@pytest.mark.parametrize("severity", ["medium", "high", "critical"])
def test_true_positive_never_lowers_existing_severity(
    db_session, auto_analysis, monkeypatch, severity,
):
    import asyncio
    from tests.conftest import run_analysis_fixture

    incident = Incident(title="Synthetic", description="Synthetic", severity=severity)
    db_session.add(incident)
    db_session.commit()
    incident_id = incident.id
    monkeypatch.setattr(settings, "auto_close_levels", "low,medium,high,critical")

    async def fake_llm(context):
        return recommendation("True Positive", "monitor")

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_llm)
    asyncio.run(run_analysis_fixture(incident_id))
    db_session.expire_all()
    saved = db_session.get(Incident, incident_id)
    assert saved.severity == severity
    assert saved.status == "in_progress"
    assert db_session.query(ResponseAction).count() == 0
    assert not auto_analysis.requests


@pytest.mark.parametrize("transitions", [("closed",), ("closed", "in_progress")])
def test_operator_change_during_inference_wins(
    client, db_session, auto_analysis, monkeypatch, transitions,
):
    import asyncio
    from tests.conftest import run_analysis_fixture

    incident = Incident(
        title="Synthetic", description="Synthetic", severity="low", status="in_progress",
    )
    db_session.add(incident)
    db_session.commit()
    incident_id = incident.id
    old_epoch = incident.updated_at

    async def fake_llm(context):
        # The real PATCH, using another session while inference is in progress.
        for status in transitions:
            payload = {"status": status}
            if status == "closed":
                payload["summary"] = "Решение оператора"
            changed = client.patch(f"{API}/incidents/{incident_id}/status", json=payload)
            assert changed.status_code == 200
        return recommendation("True Positive", "monitor")

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_llm)
    asyncio.run(run_analysis_fixture(incident_id))
    db_session.expire_all()
    current = db_session.get(Incident, incident_id)
    assert current.updated_at != old_epoch
    assert current.status == transitions[-1]
    assert current.summary == "Решение оператора"
    assert current.severity == "low"
    assert db_session.query(Analysis).filter_by(incident_id=incident_id).count() == 0
    logs = client.get(f"{API}/audit-logs").json()
    assert any(row["event_type"] == "incident_analysis_skipped" and
               row["details"]["reason"] == "incident_status_changed" for row in logs)
    assert not auto_analysis.requests


def test_stale_queued_epoch_skips_without_inference(client, db_session, engine, monkeypatch):
    import asyncio
    from sqlalchemy.orm import Session
    from app.services.auto_analysis import _run_incident_analysis

    incident = Incident(
        title="Synthetic", description="Synthetic", severity="low", status="in_progress",
    )
    db_session.add(incident)
    db_session.commit()
    incident_id = incident.id
    old_epoch = incident.status, incident.updated_at
    assert client.patch(f"{API}/incidents/{incident_id}/status", json={"status": "in_progress"}).status_code == 200

    async def unexpected_llm(context):
        pytest.fail("stale epoch must not start inference")

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", unexpected_llm)
    with Session(engine) as worker:
        result = asyncio.run(_run_incident_analysis(
            worker, worker.get(Incident, incident_id), initiated_by="auto_analysis",
            expected_status_epoch=old_epoch,
        ))
        worker.commit()
    assert result["skipped"] == "incident_status_changed"
    assert db_session.query(Analysis).filter_by(incident_id=incident_id).count() == 0
