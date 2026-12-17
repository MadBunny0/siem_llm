"""Opt-in FastAPI ingress regressions against a fresh synthetic PostgreSQL DB."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
import re
from threading import Barrier
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.schema import CreateSchema

from app.api import ingest_routes
from app.config import settings
from app.db import get_db
from app.main import app
from app.models import Base, Event, IngestReceipt

PATH = "/api/v1/ingest/wazuh"
DSN_ENV = "SIEM_INGRESS_PG_DSN"
MIN_PORT = 1024


@pytest.fixture
def isolated_postgres(monkeypatch):
    raw = os.getenv(DSN_ENV)
    if not raw:
        pytest.skip(f"Set {DSN_ENV} explicitly for the disposable PostgreSQL lab")
    try:
        url = make_url(raw)
    except (ArgumentError, TypeError, ValueError):
        pytest.fail("Invalid PostgreSQL lab DSN")
    if (
        url.drivername != "postgresql+psycopg" or url.host != "127.0.0.1"
        or not url.port or url.port <= MIN_PORT or url.username != "siem_lab"
        or not re.fullmatch(r"siem_ingress_test(?:_[a-f0-9]{8,32})?", url.database or "")
        or url.query or url.password is not None
    ):
        pytest.fail("Refusing to touch anything except the explicit disposable IPv4 loopback PostgreSQL lab")
    schema = f"siem_ingress_test_{uuid4().hex}"
    admin = create_engine(url, connect_args={"connect_timeout": 3})
    try:
        with admin.begin() as conn:
            database, user, address, public_relations = conn.execute(text("""
                SELECT current_database(), current_user, host(inet_server_addr()),
                    (SELECT count(*) FROM pg_catalog.pg_class c
                     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname = 'public')
            """)).one()
            if (database, user, address, public_relations) != (url.database, url.username, url.host, 0):
                pytest.fail("The database must be a fresh synthetic loopback PostgreSQL lab")
            conn.execute(CreateSchema(schema))
    finally:
        admin.dispose()

    # Each test creates a brand-new schema in the disposable database. Do not
    # truncate or drop any existing objects, even if a test is run twice.
    engine = create_engine(
        url, connect_args={
            "options": f"-csearch_path={schema} -cstatement_timeout=10000",
            "connect_timeout": 3,
        },
    )
    Base.metadata.create_all(engine)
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
    try:
        yield connection
    finally:
        engine.dispose()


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

def test_sqlite_first_intake_then_replay_is_still_supported(client, db_session):
    first = client.post(PATH, json=_alert())
    repeat = client.post(PATH, json=_alert())
    assert first.status_code == repeat.status_code == 200
    assert first.json()["event_id"] > 0
    assert "duplicate" not in first.json()
    assert repeat.json() == {**first.json(), "duplicate": True}
    assert db_session.scalar(select(func.count()).select_from(Event)) == 1
    assert db_session.scalar(select(func.count()).select_from(IngestReceipt)) == 1
