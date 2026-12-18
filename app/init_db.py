"""Run additive schema revisions and provision an explicitly configured first admin."""

import argparse
import logging
import os
from collections.abc import Mapping
from typing import Final

from sqlalchemy import Column, MetaData, String, Table, inspect, select, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app import models
from app.db import Base, engine
from app.init_catalog import (
    CORRELATION_RULES, GUARDED_IMPORT_RULE, PLAYBOOKS,
    VPN_PLAYBOOK_DESCRIPTION, VPN_PLAYBOOK_STEPS, VPN_PLAYBOOK_SUCCESS,
)
from app.services.security import hash_password
from app.services.validation import ALLOWED_ACTIONS

logger = logging.getLogger(__name__)

_HISTORY = Table(
    "siem_init_history",
    MetaData(),
    Column("revision", String(100), primary_key=True),
)
_CORE_TABLES: Final = (
    "users", "assets", "events", "incidents", "incident_events", "analyses",
    "notification_logs", "correlation_rules", "network_zones", "playbooks",
    "response_actions", "validation_policy", "audit_logs",
)
_LEGACY_COLUMNS: Final = {
    "correlation_rules": {
        "min_events": "INTEGER NOT NULL DEFAULT 1",
        "mitre_tactic": "VARCHAR(50)",
        "mitre_technique": "VARCHAR(50)",
        "escalated_by_vendor": "BOOLEAN NOT NULL DEFAULT FALSE",
    },
    "playbooks": {"success_criteria": "JSON"},
    "incidents": {
        "manual_actions": "JSON",
        "severity_factors": "JSON",
        "rule_id": "INTEGER",
        "summary": "TEXT",
    },
}
_LEGACY_INDEXES: Final = {
    "events": ("ix_events_timestamp", "ix_events_src_ip", "ix_events_user", "ix_events_asset_id"),
    "incidents": ("ix_incidents_status", "ix_incidents_severity", "ix_incidents_created_at"),
    "analyses": ("ix_analyses_incident_id", "ix_analyses_created_at"),
    "audit_logs": ("ix_audit_logs_timestamp", "ix_audit_logs_incident_id"),
    "notification_logs": ("ix_notification_logs_created_at",),
    "response_actions": ("ix_response_actions_incident_id",),
}
_FEATURE_REVISIONS: Final = (
    ("003_response_plans", ("response_plans",)),
    ("004_analysis_queue_and_ingest_receipts", ("analysis_jobs", "analysis_requests", "ingest_receipts")),
)
_BOOTSTRAP = "bootstrap_v1"
_GUARDED_IMPORT = "005_guarded_import_policy"
_VPN_CATALOG = "006_vpn_builtin_description"
_DEMO_CATALOG = "demo_catalog_v1"
_DEMO_USER = "demo_analyst_v1"


class InitializationError(RuntimeError):
    """Report a safe initialization error without printing sensitive configuration."""


def _lock(conn: Connection) -> None:
    if conn.dialect.name != "postgresql":
        raise InitializationError("Database initialization requires PostgreSQL.")
    # Transaction-scoped lock shared by init and seed operations.
    conn.execute(text("SELECT pg_advisory_xact_lock(1936287085, 1)"))


def _record(conn: Connection, key: str) -> None:
    conn.execute(_HISTORY.insert().values(revision=key))


def _history(conn: Connection) -> set[str]:
    return set(conn.scalars(select(_HISTORY.c.revision)))


def _create_tables(conn: Connection, names: tuple[str, ...]) -> None:
    Base.metadata.create_all(conn, tables=[Base.metadata.tables[name] for name in names])


def _repair_legacy_columns_and_indexes(conn: Connection) -> None:
    schema = inspect(conn)
    quote = conn.dialect.identifier_preparer.quote
    for table, additions in _LEGACY_COLUMNS.items():
        existing = {column["name"] for column in schema.get_columns(table)}
        for name, definition in additions.items():
            if name not in existing:
                conn.exec_driver_sql(f"ALTER TABLE {quote(table)} ADD COLUMN {quote(name)} {definition}")
    for table, names in _LEGACY_INDEXES.items():
        indexes = {index.name: index for index in Base.metadata.tables[table].indexes}
        for name in names:
            indexes[name].create(conn, checkfirst=True)


def _credentials(
    env: Mapping[str, str], prefix: str, *, required: bool
) -> tuple[str, str] | None:
    username = env.get(f"{prefix}_USERNAME", "").strip()
    password = env.get(f"{prefix}_PASSWORD", "")
    if not required and not username and not password:
        return None
    if not (1 <= len(username) <= 100) or len(password) < 12 or not password.strip():
        raise InitializationError(
            f"Set {prefix}_USERNAME (1–100 characters) and "
            f"{prefix}_PASSWORD (at least 12 characters)."
        )
    return username, password


def _bootstrap_fresh(conn: Connection, credentials: tuple[str, str]) -> None:
    username, password = credentials
    with Session(bind=conn) as session:
        session.add(models.User(username=username, password_hash=hash_password(password), role="admin"))
        session.add_all(models.CorrelationRule(**row) for row in CORRELATION_RULES)
        session.add_all(models.Playbook(**row) for row in PLAYBOOKS)
        session.add_all(
            models.ValidationPolicy(severity=severity, allowed_actions=sorted(actions))
            for severity, actions in ALLOWED_ACTIONS.items()
        )
        session.flush()


def _refresh_builtin_vpn_playbook(conn: Connection) -> None:
    """Refresh only the unchanged old built-in text, not policies or history."""
    with Session(bind=conn) as session:
        for row in session.scalars(select(models.Playbook).where(models.Playbook.name == "terminate_vpn")):
            if (
                row.description == "Разрыв VPN-сессии нарушителя (OpenVPN management: kill по учётной записи)"
                and row.allowed_actions == ["terminate_vpn"]
                and row.steps == [{"action": "terminate_vpn", "target": "{{user}}", "tool": "openvpn-management"}]
                and row.success_criteria == ["VPN-сессия нарушителя разорвана (management kill)",
                                             "Трафик нарушителя через туннель прекращается"]
            ):
                row.description, row.steps, row.success_criteria = (
                    VPN_PLAYBOOK_DESCRIPTION, VPN_PLAYBOOK_STEPS, VPN_PLAYBOOK_SUCCESS,
                )
        session.flush()


def initialize_database(bind: Engine, env: Mapping[str, str]) -> None:
    """Apply new revisions without replaying bootstrap on an existing database."""
    with bind.begin() as conn:
        _lock(conn)
        tables = set(inspect(conn).get_table_names())
        app_tables = set(_CORE_TABLES).union(*(names for _, names in _FEATURE_REVISIONS))
        app_tables.add("execution_targets")  # recognize historical deployments; do not modify it
        fresh = _HISTORY.name not in tables and not tables.intersection(app_tables)
        credentials = _credentials(env, "SIEM_BOOTSTRAP_ADMIN", required=True) if fresh else None

        _HISTORY.create(conn, checkfirst=True)
        applied = _history(conn)
        if "001_core_schema" not in applied:
            _create_tables(conn, _CORE_TABLES)
            _record(conn, "001_core_schema")
        if "002_legacy_columns_and_indexes" not in applied:
            _repair_legacy_columns_and_indexes(conn)
            _record(conn, "002_legacy_columns_and_indexes")
        for revision, names in _FEATURE_REVISIONS:
            # A feature revision is not stamped in builds without its ORM models.
            if revision not in applied and all(name in Base.metadata.tables for name in names):
                _create_tables(conn, names)
                _record(conn, revision)
        if _BOOTSTRAP not in applied:
            if credentials is not None:
                _bootstrap_fresh(conn, credentials)
            _record(conn, _BOOTSTRAP)
        if _GUARDED_IMPORT not in applied:
            columns = {column["name"] for column in inspect(conn).get_columns("correlation_rules")}
            if set(models.CorrelationRule.__table__.columns.keys()) <= columns:
                # Install only this rule, preserving every existing setting.
                with Session(bind=conn) as session:
                    present = session.scalar(select(models.CorrelationRule.id)
                        .where(models.CorrelationRule.name == GUARDED_IMPORT_RULE["name"]).limit(1))
                    if present is None:
                        session.add(models.CorrelationRule(**GUARDED_IMPORT_RULE))
                        session.flush()
                _record(conn, _GUARDED_IMPORT)
            else:
                logger.warning("Guarded import rule not installed: correlation rule layout is incomplete.")
        if _VPN_CATALOG not in applied:
            _refresh_builtin_vpn_playbook(conn)
            _record(conn, _VPN_CATALOG)


def seed_demo(bind: Engine, env: Mapping[str, str]) -> None:
    """Opt in to synthetic reference data; never create events or incidents."""
    with bind.begin() as conn:
        _lock(conn)
        if not inspect(conn).has_table(_HISTORY.name):
            raise InitializationError("Initialize the database before installing demo data.")
        applied = _history(conn)
        if _BOOTSTRAP not in applied:
            raise InitializationError("Initialize the database before installing demo data.")
        with Session(bind=conn) as session:
            if _DEMO_CATALOG not in applied:
                from app.init_catalog import DEMO_ASSETS, DEMO_ZONES

                for model, column, rows in (
                    (models.Asset, models.Asset.name, DEMO_ASSETS),
                    (models.NetworkZone, models.NetworkZone.cidr, DEMO_ZONES),
                ):
                    for row in rows:
                        ref = session.scalar(select(model.id).where(column == row[column.key]))
                        if ref is None:
                            session.add(model(**row))
                session.flush()
                _record(conn, _DEMO_CATALOG)
            if _DEMO_USER not in applied:
                supplied = _credentials(env, "SIEM_DEMO_ANALYST", required=False)
                if supplied is not None:
                    username, password = supplied
                    user = session.scalar(select(models.User.id).where(models.User.username == username))
                    if user is not None:
                        raise InitializationError("The chosen demo username is already in use.")
                    session.add(models.User(username=username, password_hash=hash_password(password), role="analyst"))
                    session.flush()
                    _record(conn, _DEMO_USER)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", nargs="?", choices=("init", "seed-demo"), default="init")
    args = parser.parse_args()
    action = initialize_database if args.command == "init" else seed_demo
    try:
        action(engine, os.environ)
    except InitializationError as exc:
        parser.exit(1, f"{exc}\n")
    except SQLAlchemyError as exc:
        # Do not log bound parameters (e.g. password hashes) or the configured URL.
        parser.exit(1, f"Database command failed ({type(exc).__name__}). No changes committed.\n")
    logger.info("Database command completed: %s", args.command)


if __name__ == "__main__":
    main()
