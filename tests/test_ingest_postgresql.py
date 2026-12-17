"""Opt-in FastAPI ingress regressions against a fresh synthetic PostgreSQL DB."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Barrier

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from app.api import ingest_routes
from app.config import settings
from app.db import get_db
from app.main import app
from app.models import Event, IngestReceipt

PATH = "/api/v1/ingest/wazuh"



@pytest.fixture
def isolated_postgres(engine, monkeypatch):
    """Reuse the attested fresh schema, including for overlapping requests."""
    session_factory = sessionmaker(bind=engine, autoflush=False)

    def forbidden_background(*args, **kwargs):
        raise AssertionError("Synthetic ingest must never start an analysis")

    @contextmanager
    def connection():
        with session_factory() as session:
            yield session

    def fake_get_db():
        with connection() as session:
            yield session

    async def disable_lifespan_worker():
        """The HTTP lifecycle is exercised, but the queue poller stays off."""

    monkeypatch.setattr(settings, "auto_analysis", False)
    monkeypatch.setattr("app.main.analysis_worker", disable_lifespan_worker)
    monkeypatch.setattr(ingest_routes, "process_job", forbidden_background)
    monkeypatch.setitem(app.dependency_overrides, get_db, fake_get_db)
    yield connection


def _alert():
    return {
        "id": "synthetic-security-event-1",
        "timestamp": "2026-01-01T10:00:00Z",
        "manager": {"name": "synthetic-manager"},
        "rule": {"level": 3, "groups": ["synthetic-audit"]},
        "data": {"srcip": "192.0.2.10"},
        "full_log": "synthetic fixture only",
    }


def _rows(connect):
    with connect() as db:
        return (
            db.scalar(select(func.count()).select_from(Event)),
            db.scalar(select(func.count()).select_from(IngestReceipt)),
        )


def test_postgresql_first_replay_and_conflicting_body(isolated_postgres):
    alert = _alert()
    with TestClient(app) as client:
        created = client.post(PATH, json=alert)
        replay = client.post(PATH, json=alert)
        conflict = client.post(PATH, json={**alert, "full_log": "synthetic changed fixture"})

    assert created.status_code == 200 and created.json()["event_id"] > 0
    assert "duplicate" not in created.json()
    assert replay.status_code == 200 and replay.json() == {**created.json(), "duplicate": True}
    assert conflict.status_code == 409
    assert _rows(isolated_postgres) == (1, 1)


def test_postgresql_receipt_rolls_back_with_event_then_retry_succeeds(isolated_postgres, monkeypatch):
    real_ingest = ingest_routes.ingest_alert

    def forced_rollback(db, payload, *, commit):
        assert commit is False
        real_ingest(db, payload, commit=commit)
        assert db.scalar(select(func.count()).select_from(Event)) == 1
        assert db.scalar(select(func.count()).select_from(IngestReceipt)) == 1
        raise RuntimeError("synthetic transaction abort")

    with TestClient(app, raise_server_exceptions=False) as client:
        monkeypatch.setattr(ingest_routes, "ingest_alert", forced_rollback)
        failed = client.post(PATH, json=_alert())
        assert failed.status_code == 500
        assert _rows(isolated_postgres) == (0, 0)
        monkeypatch.setattr(ingest_routes, "ingest_alert", real_ingest)
        retry = client.post(PATH, json=_alert())

    assert retry.status_code == 200 and retry.json()["event_id"] > 0
    assert "duplicate" not in retry.json()
    assert _rows(isolated_postgres) == (1, 1)


def test_postgresql_parallel_receipts_allow_one_event(isolated_postgres, monkeypatch):
    start_together = Barrier(2)
    real_reserve = ingest_routes.reserve_alert

    def synchronized_reserve(db, payload):
        start_together.wait(timeout=5)
        return real_reserve(db, payload)

    def post():
        with TestClient(app) as client:
            response = client.post(PATH, json=_alert())
            assert response.status_code == 200
            return response.json()

    monkeypatch.setattr(ingest_routes, "reserve_alert", synchronized_reserve)
    with ThreadPoolExecutor(max_workers=2) as pool:
        a, b = [future.result(timeout=15) for future in [pool.submit(post), pool.submit(post)]]
    assert sum(bool(result.get("duplicate")) for result in (a, b)) == 1
    assert a["event_id"] == b["event_id"] > 0
    assert _rows(isolated_postgres) == (1, 1)
