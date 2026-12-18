"""PostgreSQL-only DB fixtures; tests use an explicitly attested disposable lab."""

import os
from pathlib import Path
import re
from secrets import compare_digest
import stat
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool
from sqlalchemy.schema import CreateSchema

# app.db creates its engine at import time. Never point it at a deployment,
# even when collecting pure tests without the disposable lab variables.
os.environ["DATABASE_URL"] = "postgresql+psycopg://blocked@127.0.0.1:1/blocked"
os.environ["WAZUH_API_URL"] = "https://blocked.invalid"
os.environ["OLLAMA_URL"] = "https://blocked.invalid"
os.environ["LLM_API_KEY"] = ""
# An operator's .env may point at a real VPN. Ordinary tests never do.
for key in ("VPN_CONTROL_URL", "VPN_CONTROL_SERVER_ID", "VPN_CONTROL_CA",
            "VPN_CONTROL_CLIENT_CERT", "VPN_CONTROL_CLIENT_KEY"):
    os.environ[key] = ""
os.environ.pop("PGPASSWORD", None)

import app.services.wazuh_api as wazuh_api
from app.services import vpn_control
from app.config import settings
from app.db import get_db
from app.main import app
from app.models import Base
from tests.test_execution import MockWazuhAPI


DSN_ENV = "SIEM_TEST_POSTGRES_DSN"
TOKEN_ENV = "SIEM_TEST_POSTGRES_ATTESTATION"
LAB_NAME = re.compile(r"siem_test_[a-f0-9]{12}", re.ASCII)


@pytest.fixture(scope="session")
def test_postgres_url():
    """Only accept the launcher contract; do not connect or write here."""
    raw, token = os.environ.get(DSN_ENV), os.environ.get(TOKEN_ENV)
    if raw is None and token is None:
        pytest.skip(f"Set {DSN_ENV} and {TOKEN_ENV} via the disposable PostgreSQL test launcher")
    if not raw or not token or re.fullmatch(r"[a-f0-9]{64}", token, re.ASCII) is None:
        pytest.fail("Missing or invalid disposable PostgreSQL attestation", pytrace=False)
    try:
        url = make_url(raw)
    except (SQLAlchemyError, TypeError, ValueError):
        pytest.fail("Invalid disposable PostgreSQL DSN", pytrace=False)
    if not (
        url.drivername == "postgresql+psycopg" and url.host == "127.0.0.1"
        and url.port is not None and 1024 < url.port <= 65535
        and LAB_NAME.fullmatch(url.database or "") and url.username == url.database
        and not url.query and url.password != ""
    ):
        pytest.fail("Refusing to use a non-disposable, non-loopback PostgreSQL URL", pytrace=False)
    return url


def _passfile(url):
    if url.password is not None:
        return os.devnull
    path = Path(os.environ.get("PGPASSFILE", ""))
    try:
        info = path.lstat() if path.is_absolute() else None
    except OSError:
        info = None
    if not (
        info and stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077
        and (not hasattr(os, "getuid") or info.st_uid == os.getuid())
    ):
        pytest.fail("Disposable PostgreSQL requires an absolute owner-only PGPASSFILE", pytrace=False)
    return str(path)


def _connect_args(url, search_path, passfile):
    # Explicit hostaddr prevents an ambient libpq PGHOSTADDR from bypassing
    # the loopback DSN. No TLS/GSS negotiation or external credential files.
    return {
        "hostaddr": "127.0.0.1", "sslmode": "disable", "gssencmode": "disable",
        "connect_timeout": 3, "passfile": passfile,
        "options": f"-csearch_path={search_path} -cstatement_timeout=10000",
    }


def _attest_connection(conn, url, token):
    """Fixed read-only checks, before any DDL on this connection."""
    try:
        identity = tuple(conn.execute(text(
            "SELECT current_database(), current_user, host(inet_server_addr())"
        )).one())
        if identity != (url.database, url.username, url.host):
            pytest.fail("Unexpected PostgreSQL server or test role", pytrace=False)
        markers = conn.execute(text(
            "SELECT token FROM public.siem_test_fixture_attestation LIMIT 2"
        )).scalars().all()
    except SQLAlchemyError:
        pytest.fail("PostgreSQL test database attestation was not readable", pytrace=False)
    if len(markers) != 1 or not isinstance(markers[0], str) or not compare_digest(markers[0], token):
        pytest.fail("PostgreSQL test database attestation did not match", pytrace=False)


@pytest.fixture
def pg_empty_engine(test_postgres_url):
    """Fresh, empty, unprivileged namespace; never use public for test DDL."""
    url = test_postgres_url
    token = os.environ[TOKEN_ENV]
    passfile = _passfile(url)
    schema = f"siem_case_{uuid4().hex}"
    admin = create_engine(
        url, connect_args=_connect_args(url, "pg_catalog", passfile),
        poolclass=NullPool, hide_parameters=True,
    )
    try:
        try:
            with admin.begin() as conn:
                _attest_connection(conn, url, token)
                conn.execute(CreateSchema(schema))
        except SQLAlchemyError:
            pytest.fail("Could not create an isolated schema in attested PostgreSQL", pytrace=False)
    finally:
        admin.dispose()

    engine = create_engine(
        url, connect_args=_connect_args(url, schema, passfile), hide_parameters=True,
    )
    try:
        with engine.connect() as conn:
            _attest_connection(conn, url, token)
            if conn.scalar(text("SELECT current_schema()")) != schema:
                pytest.fail("PostgreSQL test connection did not enter its own schema", pytrace=False)
        yield engine
    finally:
        # No DROP/TRUNCATE at all. The launcher owns the disposable cluster.
        engine.dispose()


@pytest.fixture
def engine(pg_empty_engine):
    """Ordinary tests get the ORM tables in the fresh PostgreSQL namespace."""
    Base.metadata.create_all(pg_empty_engine)
    return pg_empty_engine


@pytest.fixture
def db(engine):
    """Service tests keep their own session and explicit transaction boundaries."""
    with sessionmaker(bind=engine)() as session:
        yield session


@pytest.fixture
def db_session(engine):
    """Seed and observe from a session separate from FastAPI request sessions."""
    with sessionmaker(bind=engine)() as session:
        yield session


@pytest.fixture(autouse=True)
def _reject_real_http(monkeypatch):
    """MockTransport and ASGI remain usable; external HTTP never starts."""
    def denied(*_args, **_kwargs):
        raise AssertionError("Only mocked HTTP is allowed in SIEM tests")

    async def denied_async(*args, **kwargs):
        return denied(*args, **kwargs)

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", denied)
    monkeypatch.setattr(vpn_control, "_tls", denied)  # Do not replace stdlib TLS for the isolated triage tests.
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", denied_async)


@pytest.fixture
def wazuh_mock(monkeypatch):
    """Wazuh API подменяется фейком на httpx.MockTransport (общий с
    test_execution.py). В реестр агентов добавлен «test-host» — агент из
    алертов make_alert() (test_routes); остальным модулям лишний агент
    безвреден. Возвращает MockWazuhAPI — тесты могут расширять реестр
    (api.agents.append(...))."""
    api = MockWazuhAPI()
    api.agents.append({"id": "099", "name": "test-host", "status": "active"})

    def create_client():
        return httpx.Client(
            transport=httpx.MockTransport(api.handler),
            base_url="https://wazuh-mock:55000",
            timeout=5,
        )

    monkeypatch.setattr(wazuh_api, "_create_client", create_client)
    yield api


@pytest.fixture
def client(engine, monkeypatch):
    """FastAPI TestClient with distinct request sessions and no lifespan worker."""
    monkeypatch.setattr(settings, "auto_analysis", False)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    monkeypatch.setattr("app.db.SessionLocal", session_factory)

    def override_get_db():
        with session_factory() as session:
            yield session

    monkeypatch.setitem(app.dependency_overrides, get_db, override_get_db)
    test_client = TestClient(app)
    try:
        yield test_client
    finally:
        test_client.close()
        app.dependency_overrides.pop(get_db, None)
        # Module-specific TestClient wrappers may set an authentication mock.
        from app.services.auth import get_current_user

        app.dependency_overrides.pop(get_current_user, None)


async def run_analysis_fixture(incident_id):
    """Run the actual decision flow with a fixture session, bypassing only the queue."""
    from app.db import SessionLocal
    from app.models import Incident
    from app.services.auto_analysis import _run_incident_analysis

    with SessionLocal() as db:
        await _run_incident_analysis(db, db.get(Incident, incident_id), initiated_by="auto_analysis")
        db.commit()
