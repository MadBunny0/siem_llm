"""Analysis queue and ingress receipts through in-process API calls."""

import asyncio
from datetime import timedelta

import pytest
from fastapi import BackgroundTasks
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.config import settings
from app.models import Analysis, AnalysisJob, Base, Event, Incident, IngestReceipt, ResponseAction
from app.services import analysis_jobs
from tests.test_routes import API, _low_alert, _seed_low_rule, client  # noqa: F401


@pytest.fixture
def engine(tmp_path):
    """Use distinct SQLite connections to verify jobs commit before work starts."""
    engine = create_engine(f"sqlite:///{tmp_path / 'analysis-jobs.db'}")
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        engine.dispose()


def _incident(db):
    item = Incident(title="Synthetic", description="Synthetic", severity="low")
    db.add(item)
    db.commit()
    return item.id


def _fake_model(monkeypatch, engine):
    calls = []

    async def fake(context):
        calls.append(context["incident_id"])
        return {
            "description": "Synthetic", "attack_type": "test",
            "verdict": "Pending", "recommended_action": "monitor",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake)
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))
    return calls


def _submit(client, incident_id, key):
    response = client.post(
        f"{API}/incidents/{incident_id}/analyze", headers={"Idempotency-Key": key},
    )
    assert response.status_code == 200
    receipt = response.json()
    assert receipt["analysis"]["job_id"] == receipt["job_id"]
    return receipt["job_id"]


def _job(client, incident_id, job_id):
    return client.get(f"{API}/incidents/{incident_id}/analysis-jobs/{job_id}")


def test_manual_receipt_id_replays_and_completed_status_points_to_exact_analysis(
    client, db_session, engine, monkeypatch, wazuh_mock,
):
    incident_id = _incident(db_session)
    other_incident_id = _incident(db_session)
    calls = _fake_model(monkeypatch, engine)
    job_id = _submit(client, incident_id, "synthetic-request-1")
    assert _submit(client, incident_id, "synthetic-request-1") == job_id
    assert calls == [incident_id]
    result = _job(client, incident_id, job_id)
    assert result.status_code == 200
    saved_id = db_session.scalars(select(Analysis.id).where(Analysis.incident_id == incident_id)).one()
    assert result.json() == {
        "id": job_id, "incident_id": incident_id, "state": "completed",
        "analysis_id": saved_id, "error": None,
    }
    assert client.get(f"{API}/incidents/{incident_id}").json()["analysis_job"] == result.json()
    assert _job(client, incident_id, job_id + 100).status_code == 404
    assert _job(client, other_incident_id, job_id).status_code == 404
    assert _job(client, other_incident_id + 100, job_id).status_code == 404
    assert db_session.scalars(select(ResponseAction)).all() == []
    assert not wazuh_mock.requests


def test_receipt_is_committed_before_scheduling_and_recovered_by_exact_id(
    client, db_session, engine, monkeypatch,
):
    incident_id = _incident(db_session)
    calls = _fake_model(monkeypatch, engine)
    scheduled = []

    def lost_background_task(self, func, job_id):
        # Observe the commit via a separate connection while still in the POST.
        with Session(engine) as observer:
            assert observer.get(AnalysisJob, job_id).state == "queued"
        scheduled.append(job_id)

    monkeypatch.setattr(BackgroundTasks, "add_task", lost_background_task)
    job_id = _submit(client, incident_id, "synthetic-request-lost-hook")
    alias = _submit(client, incident_id, "synthetic-request-aliased")
    assert alias == job_id
    assert scheduled and all(item == job_id for item in scheduled)
    assert calls == []
    assert _job(client, incident_id, job_id).json()["state"] == "queued"

    asyncio.run(analysis_jobs.process_job(job_id + 100))
    assert calls == []
    asyncio.run(analysis_jobs.process_job(job_id))
    asyncio.run(analysis_jobs.process_job(job_id))
    assert calls == [incident_id]
    assert _submit(client, incident_id, "synthetic-request-aliased") == job_id
    status = _job(client, incident_id, job_id).json()
    assert status["state"] == "completed"
    assert db_session.get(Analysis, status["analysis_id"]).incident_id == incident_id
    assert len(db_session.scalars(select(AnalysisJob)).all()) == 1


def test_expired_running_job_fails_visibly_and_does_not_replay(
    client, db_session, engine, monkeypatch,
):
    incident_id = _incident(db_session)
    calls = _fake_model(monkeypatch, engine)
    monkeypatch.setattr(BackgroundTasks, "add_task", lambda *args, **kwargs: None)
    job_id = _submit(client, incident_id, "synthetic-interrupted")
    with Session(engine) as worker:
        token = analysis_jobs.claim(worker, job_id)
        assert token
        item = worker.get(AnalysisJob, job_id, populate_existing=True)
        item.lease_until = analysis_jobs.now() - timedelta(seconds=1)
        worker.commit()
        analysis_jobs.expire_interrupted(worker)
        # An interrupted worker cannot publish a result after its lease expired.
        stale = Analysis(incident_id=incident_id, model="mock", prompt="mock", description="mock")
        worker.add(stale)
        worker.flush()
        analysis_jobs._finish(worker, job_id, token, stale.id, None)

    status = _job(client, incident_id, job_id).json()
    assert status["state"] == "failed"
    assert status["analysis_id"] is None
    assert status["error"]
    assert _submit(client, incident_id, "synthetic-interrupted") == job_id
    asyncio.run(analysis_jobs.process_job(job_id))
    assert calls == []
    assert db_session.scalars(select(Analysis)).all() == []
    retry_id = _submit(client, incident_id, "synthetic-new-request")
    assert retry_id != job_id
    asyncio.run(analysis_jobs.process_job(retry_id))
    assert calls == [incident_id]
    assert _job(client, incident_id, retry_id).json()["state"] == "completed"
    assert _job(client, incident_id, job_id).json()["state"] == "failed"


def test_repeated_wazuh_id_is_idempotent_and_conflicting_body_rejected(
    client, db_session, engine, monkeypatch,
):
    _seed_low_rule(db_session)
    calls = _fake_model(monkeypatch, engine)
    monkeypatch.setattr(settings, "auto_analysis", True)
    monkeypatch.setattr(settings, "auto_analysis_levels", "low")
    monkeypatch.setattr(BackgroundTasks, "add_task", lambda *args, **kwargs: None)
    alert = _low_alert(manager={"name": "synthetic-manager"}, id="synthetic-alert-1")
    endpoint = f"{API}/ingest/wazuh"
    first = client.post(endpoint, json=alert)
    second = client.post(endpoint, json=dict(reversed(list(alert.items()))))
    assert first.status_code == second.status_code == 200
    initial, replay = first.json(), second.json()
    assert replay["duplicate"] is True
    assert replay["event_id"] == initial["event_id"]
    assert replay["analysis"]["job_id"] == initial["analysis"]["job_id"]
    conflict = client.post(endpoint, json={**alert, "full_log": "synthetic changed body"})
    assert conflict.status_code == 409
    assert db_session.scalars(select(Event.id)).all() == [initial["event_id"]]
    assert db_session.scalars(select(AnalysisJob.id)).all() == [initial["analysis"]["job_id"]]
    assert len(db_session.scalars(select(IngestReceipt)).all()) == 1
    assert calls == []


def test_distinct_no_id_payloads_remain_separate_events(client, db_session):
    _seed_low_rule(db_session)
    endpoint = f"{API}/ingest/wazuh"
    alert = _low_alert(full_log="synthetic A")
    first = client.post(endpoint, json=alert)
    copy = client.post(endpoint, json=alert)
    distinct = client.post(endpoint, json={**alert, "full_log": "synthetic B"})
    assert first.status_code == copy.status_code == distinct.status_code == 200
    assert first.json()["event_id"] == copy.json()["event_id"]
    assert copy.json()["duplicate"] is True
    assert distinct.json()["event_id"] != first.json()["event_id"]
    assert len(db_session.scalars(select(Event)).all()) == 2
