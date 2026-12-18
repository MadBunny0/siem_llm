"""Schema/seed contracts against a verified disposable PostgreSQL schema."""

from secrets import token_urlsafe

import pytest
from sqlalchemy import Column, Integer, Table, func, inspect, select, text
from sqlalchemy.orm import Session

from app import init_db, models
from app.services.security import verify_password


def _private_schema(bind):
    with bind.connect() as conn:
        namespace, search_path = conn.execute(text(
            "SELECT current_schema(), current_schemas(false)"
        )).one()
    assert namespace and namespace != "public"
    assert tuple(search_path) == (namespace,)
    return namespace


@pytest.fixture
def bind(pg_empty_engine):
    assert pg_empty_engine.dialect.name == "postgresql"
    assert inspect(pg_empty_engine).get_table_names(schema=_private_schema(pg_empty_engine)) == []
    return pg_empty_engine


@pytest.fixture
def admin_env():
    return {
        "SIEM_BOOTSTRAP_ADMIN_USERNAME": "synthetic-admin",
        "SIEM_BOOTSTRAP_ADMIN_PASSWORD": token_urlsafe(24),
    }


def _rows(session, model):
    return session.scalar(select(func.count()).select_from(model))


def test_fresh_init_requires_explicit_admin_and_leaves_no_demos(bind, admin_env):
    with pytest.raises(init_db.InitializationError, match="SIEM_BOOTSTRAP_ADMIN_USERNAME"):
        init_db.initialize_database(bind, {})
    assert inspect(bind).get_table_names(schema=_private_schema(bind)) == []

    init_db.initialize_database(bind, admin_env)
    init_db.initialize_database(bind, {})
    with Session(bind) as session:
        admin = session.scalar(select(models.User))
        assert admin.username == admin_env["SIEM_BOOTSTRAP_ADMIN_USERNAME"]
        assert admin.role == "admin"
        assert verify_password(admin_env["SIEM_BOOTSTRAP_ADMIN_PASSWORD"], admin.password_hash)
        assert _rows(session, models.User) == 1
        assert _rows(session, models.CorrelationRule) > 0
        assert session.scalar(select(models.CorrelationRule).where(
            models.CorrelationRule.name == "guarded_import_outcomes")).is_active
        assert _rows(session, models.Playbook) > 0
        assert _rows(session, models.ValidationPolicy) == 4
        for model in (models.NetworkZone, models.Asset, models.Event, models.Incident):
            assert _rows(session, model) == 0


def test_repeated_init_does_not_restore_edits_or_deletions(bind, admin_env):
    init_db.initialize_database(bind, admin_env)
    with Session(bind) as session, session.begin():
        admin = session.scalar(select(models.User))
        admin.role = "analyst"
        rule = session.scalar(select(models.CorrelationRule).order_by(models.CorrelationRule.id))
        rule.min_events = 99
        rule.priority = 77
        deleted_rule = session.scalars(select(models.CorrelationRule).order_by(models.CorrelationRule.id)).all()[-1]
        deleted_id = deleted_rule.id
        session.delete(deleted_rule)
        policy = session.scalar(select(models.ValidationPolicy).where(models.ValidationPolicy.severity == "high"))
        policy.allowed_actions = ["monitor"]
        low = session.scalar(select(models.ValidationPolicy).where(models.ValidationPolicy.severity == "low"))
        session.delete(low)
    init_db.initialize_database(bind, admin_env)
    with Session(bind) as session:
        assert session.scalar(select(models.User)).role == "analyst"
        rule = session.scalar(select(models.CorrelationRule).order_by(models.CorrelationRule.id))
        assert (rule.min_events, rule.priority) == (99, 77)
        assert session.get(models.CorrelationRule, deleted_id) is None
        policy = session.scalar(select(models.ValidationPolicy).where(models.ValidationPolicy.severity == "high"))
        assert policy.allowed_actions == ["monitor"]
        assert _rows(session, models.ValidationPolicy) == 3


def test_legacy_additive_upgrade_does_not_seed_or_rewrite(bind, admin_env):
    with bind.begin() as conn:
        models.User.__table__.create(conn)
        models.ValidationPolicy.__table__.create(conn)
        conn.execute(models.ValidationPolicy.__table__.insert().values(severity="high", allowed_actions=["monitor"]))
        conn.execute(models.User.__table__.insert().values(
            username="existing-analyst",
            password_hash="unusable-synthetic-placeholder",
            role="analyst",
        ))
        conn.exec_driver_sql(
            "CREATE TABLE correlation_rules (id INTEGER PRIMARY KEY, name TEXT, priority INTEGER)"
        )
        conn.exec_driver_sql("INSERT INTO correlation_rules VALUES (1, 'custom rule', 42)")
        conn.exec_driver_sql("CREATE TABLE execution_targets (id INTEGER PRIMARY KEY)")
        conn.exec_driver_sql("INSERT INTO execution_targets VALUES (42)")
    init_db.initialize_database(bind, admin_env)
    init_db.initialize_database(bind, {})

    namespace = _private_schema(bind)
    schema = inspect(bind)
    names = {column["name"] for column in schema.get_columns("correlation_rules", schema=namespace)}
    assert {"min_events", "mitre_tactic", "mitre_technique", "escalated_by_vendor"} <= names
    event_indexes = {index["name"]: index["column_names"] for index in schema.get_indexes(
        "events", schema=namespace,
    )}
    assert event_indexes["ix_events_user"] == ["user"]
    with bind.connect() as conn:
        assert conn.execute(text("SELECT name, priority, min_events FROM correlation_rules")).one() == (
            "custom rule", 42, 1
        )
        assert conn.scalar(text("SELECT id FROM execution_targets")) == 42
        assert conn.scalar(select(models.User.username)) == "existing-analyst"
    with Session(bind) as session:
        assert session.scalar(select(models.ValidationPolicy)).allowed_actions == ["monitor"]
        assert _rows(session, models.ValidationPolicy) == 1
        assert _rows(session, models.User) == 1
        assert session.scalar(select(models.User)).role == "analyst"
        assert _rows(session, models.Playbook) == 0
        assert _rows(session, models.Asset) == 0


def test_interrupted_first_boot_rolls_back_and_can_retry(bind, admin_env, monkeypatch):
    with monkeypatch.context() as patch:
        def interrupted(conn, credentials):
            init_db._record(conn, "synthetic_interruption")
            conn.execute(models.User.__table__.insert().values(
                username="interrupted-user", password_hash="unusable-synthetic-placeholder",
                role="analyst",
            ))
            raise RuntimeError("interrupted")

        patch.setattr(init_db, "_bootstrap_fresh", interrupted)
        with pytest.raises(RuntimeError, match="interrupted"):
            init_db.initialize_database(bind, admin_env)
    assert inspect(bind).get_table_names(schema=_private_schema(bind)) == []
    init_db.initialize_database(bind, admin_env)
    with Session(bind) as session:
        assert _rows(session, models.User) == 1


def test_demo_is_explicit_non_destructive_and_replay_safe(bind, admin_env):
    env = {
        "SIEM_DEMO_ANALYST_USERNAME": "synthetic-demo-analyst",
        "SIEM_DEMO_ANALYST_PASSWORD": token_urlsafe(24),
    }
    with pytest.raises(init_db.InitializationError, match="Initialize the database"):
        init_db.seed_demo(bind, env)
    init_db.initialize_database(bind, admin_env)
    init_db.seed_demo(bind, {})
    init_db.seed_demo(bind, env)
    init_db.seed_demo(bind, env)
    with Session(bind) as session, session.begin():
        analyst = session.scalar(select(models.User).where(models.User.role == "analyst"))
        assert verify_password(env["SIEM_DEMO_ANALYST_PASSWORD"], analyst.password_hash)
        assert _rows(session, models.Asset) == 1
        assert _rows(session, models.NetworkZone) == 2
        session.delete(analyst)
        session.delete(session.scalar(select(models.Asset)))
    init_db.initialize_database(bind, admin_env)
    init_db.seed_demo(bind, env)
    with Session(bind) as session:
        assert _rows(session, models.User) == 1
        assert _rows(session, models.Asset) == 0
        assert _rows(session, models.NetworkZone) == 2
        assert _rows(session, models.Event) == 0
        assert _rows(session, models.Incident) == 0


def test_demo_username_collision_rolls_back_catalog(bind, admin_env):
    init_db.initialize_database(bind, admin_env)
    with pytest.raises(init_db.InitializationError, match="already in use"):
        init_db.seed_demo(bind, {
            "SIEM_DEMO_ANALYST_USERNAME": admin_env["SIEM_BOOTSTRAP_ADMIN_USERNAME"],
            "SIEM_DEMO_ANALYST_PASSWORD": token_urlsafe(24),
        })
    with Session(bind) as session:
        assert _rows(session, models.Asset) == 0
        assert _rows(session, models.NetworkZone) == 0
        assert _rows(session, models.User) == 1


@pytest.mark.parametrize("revision, names", init_db._FEATURE_REVISIONS)
def test_feature_revision_is_only_recorded_when_its_tables_exist(bind, admin_env, revision, names):
    init_db.initialize_database(bind, admin_env)
    schema = inspect(bind)
    namespace = _private_schema(bind)
    present = all(schema.has_table(name, schema=namespace) for name in names)
    assert present == all(name in init_db.Base.metadata.tables for name in names)
    with bind.connect() as conn:
        assert (revision in init_db._history(conn)) == present


def test_feature_tables_are_added_on_upgrade_after_first_boot(bind, admin_env, monkeypatch):
    metadata = init_db.Base.metadata
    names = ("synthetic_job", "synthetic_receipt")
    revision = "999_synthetic_pending_feature"
    monkeypatch.setattr(init_db, "_FEATURE_REVISIONS", init_db._FEATURE_REVISIONS + ((revision, names),))
    init_db.initialize_database(bind, admin_env)
    namespace = _private_schema(bind)
    assert all(not inspect(bind).has_table(name, schema=namespace) for name in names)
    tables = [Table(name, metadata, Column("id", Integer, primary_key=True)) for name in names]
    try:
        init_db.initialize_database(bind, {})
        assert all(inspect(bind).has_table(name, schema=namespace) for name in names)
        with bind.connect() as conn:
            assert revision in init_db._history(conn)
    finally:
        for table in tables:
            metadata.remove(table)


@pytest.mark.parametrize("existing", [False, True])
def test_guarded_import_additive_revision_preserves_existing_rule(bind, admin_env, existing):
    init_db.initialize_database(bind, admin_env)
    with Session(bind) as session, session.begin():
        rule = session.scalar(select(models.CorrelationRule).where(
            models.CorrelationRule.name == "guarded_import_outcomes"))
        if existing:
            rule.is_active = False
            rule.priority = 27
        else:
            session.delete(rule)
    with bind.begin() as conn:
        # Replay the upgrade marker only against this disposable schema.
        conn.execute(init_db._HISTORY.delete().where(init_db._HISTORY.c.revision == init_db._GUARDED_IMPORT))
    init_db.initialize_database(bind, {})
    init_db.initialize_database(bind, {})
    with Session(bind) as session:
        rules = list(session.scalars(select(models.CorrelationRule).where(
            models.CorrelationRule.name == "guarded_import_outcomes")))
        assert len(rules) == 1
        assert (rules[0].is_active, rules[0].priority) == ((False, 27) if existing else (True, 9))


def test_vpn_catalog_revision_updates_only_the_exact_old_builtin(bind, admin_env):
    init_db.initialize_database(bind, admin_env)
    with Session(bind) as session, session.begin():
        base = session.scalar(select(models.Playbook).where(models.Playbook.name == "terminate_vpn"))
        base.description = "Разрыв VPN-сессии нарушителя (OpenVPN management: kill по учётной записи)"
        base.steps = [{"action": "terminate_vpn", "target": "{{user}}", "tool": "openvpn-management"}]
        base.success_criteria = ["VPN-сессия нарушителя разорвана (management kill)",
                                 "Трафик нарушителя через туннель прекращается"]
        base.priority = 91
        session.add(models.Playbook(name="custom_vpn", description="Keep this description",
                                    trigger_conditions={}, allowed_actions=["terminate_vpn"], steps=[]))
    with bind.begin() as conn:
        conn.execute(init_db._HISTORY.delete().where(init_db._HISTORY.c.revision == init_db._VPN_CATALOG))
    init_db.initialize_database(bind, {})
    init_db.initialize_database(bind, {})
    with Session(bind) as session:
        rows = {r.name:r for r in session.scalars(select(models.Playbook))}
        assert rows["terminate_vpn"].steps == init_db.VPN_PLAYBOOK_STEPS and rows["terminate_vpn"].priority == 91
        assert rows["custom_vpn"].description == "Keep this description"
