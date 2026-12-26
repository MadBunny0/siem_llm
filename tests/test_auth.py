"""Тесты авторизации (stage-09): /auth/login, /auth/me, JWT-защита эндпоинтов.

В отличие от test_routes.py (где авторизация обходится через dependency_overrides),
здесь проверяется реальный флоу: seed пользователей с PBKDF2-хешами → вход →
Bearer-токен → доступ/401/403.
"""

import jwt as pyjwt
import pytest

from app.config import settings
from app.models import User
from app.services.security import create_access_token, hash_password

API = "/api/v1"


@pytest.fixture(autouse=True)
def wazuh_mock_autouse(wazuh_mock):
    """Автоподмена Wazuh API во всех тестах модуля — общая фикстура wazuh_mock
    из conftest.py (до legacy-cleanup модуль держал собственный дубликат)."""
    return wazuh_mock


def seed_users(db_session):
    """Демо-пользователи: два аналитика и администратор."""
    db_session.add(User(username="analyst1", password_hash=hash_password("analyst123"), role="analyst"))
    db_session.add(User(username="analyst2", password_hash=hash_password("analyst123"), role="analyst"))
    db_session.add(User(username="soc_lead", password_hash=hash_password("soclead123"), role="admin"))
    db_session.commit()


def login(client, username, password):
    return client.post(f"{API}/auth/login", json={"username": username, "password": password})


def auth_header(token):
    return {"Authorization": f"Bearer {token}"}


def test_login_success(client, db_session):
    """Вход с корректными данными выдаёт JWT-токен."""
    seed_users(db_session)
    resp = login(client, "analyst1", "analyst123")
    assert resp.status_code == 200
    data = resp.json()
    assert data["token_type"] == "bearer"
    assert len(data["access_token"]) > 20


def test_login_wrong_password(client, db_session):
    """Неверный пароль → 401."""
    seed_users(db_session)
    resp = login(client, "analyst1", "wrong-password")
    assert resp.status_code == 401


def test_login_unknown_user(client, db_session):
    """Несуществующий пользователь → 401 (не раскрываем, кто именно)."""
    seed_users(db_session)
    resp = login(client, "ghost", "whatever")
    assert resp.status_code == 401


def test_me_requires_token(client, db_session):
    """GET /auth/me без токена → 401."""
    seed_users(db_session)
    assert client.get(f"{API}/auth/me").status_code == 401


def test_me_with_token(client, db_session):
    """GET /auth/me с валидным Bearer-токеном возвращает пользователя и роль."""
    seed_users(db_session)
    token = login(client, "soc_lead", "soclead123").json()["access_token"]
    resp = client.get(f"{API}/auth/me", headers=auth_header(token))
    assert resp.status_code == 200
    data = resp.json()
    assert data["username"] == "soc_lead"
    assert data["role"] == "admin"


def test_expired_token_rejected(client, db_session):
    """Просроченный JWT → 401."""
    seed_users(db_session)
    expired = pyjwt.encode(
        {"sub": "1", "username": "soc_lead", "role": "admin", "exp": 0},
        settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
    )
    resp = client.get(f"{API}/auth/me", headers=auth_header(expired))
    assert resp.status_code == 401


def test_garbage_token_rejected(client, db_session):
    """Мусорный/поддельный токен → 401."""
    seed_users(db_session)
    resp = client.get(f"{API}/auth/me", headers=auth_header("not-a-jwt"))
    assert resp.status_code == 401


def test_business_endpoint_requires_token(client, db_session):
    """Бизнес-эндпоинты защищены: GET /incidents без токена → 401."""
    seed_users(db_session)
    assert client.get(f"{API}/incidents").status_code == 401
    # с токеном — доступен
    token = login(client, "analyst1", "analyst123").json()["access_token"]
    assert client.get(f"{API}/incidents", headers=auth_header(token)).status_code == 200


def test_analyst_forbidden_on_admin_endpoints(client, db_session):
    """Аналитику запрещены CRUD правил/playbooks и confirm-action → 403."""
    seed_users(db_session)
    token = login(client, "analyst1", "analyst123").json()["access_token"]
    headers = auth_header(token)

    assert client.post(
        f"{API}/correlation-rules", json={"name": "r"}, headers=headers
    ).status_code == 403
    assert client.delete(f"{API}/correlation-rules/1", headers=headers).status_code == 403
    assert client.post(
        f"{API}/playbooks", json={"name": "p"}, headers=headers
    ).status_code == 403
    assert client.post(
        f"{API}/incidents/1/confirm-action", headers=headers,
        json={"plan_id": 1, "analysis_version": 0, "action": "block_ip"},
    ).status_code == 403
    # чтение при этом разрешено
    assert client.get(f"{API}/correlation-rules", headers=headers).status_code == 200


def test_admin_allowed_on_admin_endpoints(client, db_session):
    """Администратор создаёт и удаляет правило корреляции."""
    seed_users(db_session)
    token = login(client, "soc_lead", "soclead123").json()["access_token"]
    headers = auth_header(token)

    created = client.post(
        f"{API}/correlation-rules",
        json={"name": "r1", "conditions": []},
        headers=headers,
    )
    assert created.status_code in (200, 201)
    rule_id = created.json()["id"]
    assert client.delete(f"{API}/correlation-rules/{rule_id}", headers=headers).status_code in (200, 204)


def test_analyst_can_change_incident_status(client, db_session):
    """Смена статуса инцидента доступна любому аутентифицированному пользователю.

    Проверяется на несуществующем инциденте: 404 (а не 401/403) —
    авторизация пройдена, дело дошло до поиска инцидента.
    """
    seed_users(db_session)
    token = login(client, "analyst1", "analyst123").json()["access_token"]
    resp = client.patch(
        f"{API}/incidents/99999/status", json={"status": "closed"}, headers=auth_header(token)
    )
    assert resp.status_code == 404


def test_health_and_ingest_open(client, db_session):
    """health и ingest интеграции остаются открытыми (без токена)."""
    assert client.get(f"{API}/health").status_code == 200


def test_register_admin_only(client, db_session):
    """Создание пользователя — только администратором; дубликат → 409."""
    seed_users(db_session)
    admin_token = login(client, "soc_lead", "soclead123").json()["access_token"]
    analyst_token = login(client, "analyst1", "analyst123").json()["access_token"]

    # аналитик не может создавать пользователей
    assert client.post(
        f"{API}/auth/register",
        json={"username": "new_user", "password": "secret1"},
        headers=auth_header(analyst_token),
    ).status_code == 403

    # администратор создаёт
    created = client.post(
        f"{API}/auth/register",
        json={"username": "new_user", "password": "secret1"},
        headers=auth_header(admin_token),
    )
    assert created.status_code == 201

    # дубликат → 409
    dup = client.post(
        f"{API}/auth/register",
        json={"username": "new_user", "password": "secret1"},
        headers=auth_header(admin_token),
    )
    assert dup.status_code == 409

    # новый пользователь может войти
    assert login(client, "new_user", "secret1").status_code == 200


def test_password_hashing_roundtrip():
    """hash_password/verify_password: корректный пароль проходит, неверный — нет."""
    from app.services.security import verify_password

    stored = hash_password("s3cret-пароль")
    assert stored.startswith("pbkdf2_sha256$")
    assert verify_password("s3cret-пароль", stored) is True
    assert verify_password("wrong", stored) is False
    # битый формат хеша не должен ронять проверку
    assert verify_password("x", "broken-hash") is False


def test_token_contains_role_and_username(db_session):
    """JWT payload несёт sub/username/role — для role-зависимого UI."""
    token = create_access_token(7, "soc_lead", "admin")
    from app.services.security import decode_token

    payload = decode_token(token)
    assert payload["sub"] == "7"
    assert payload["username"] == "soc_lead"
    assert payload["role"] == "admin"


def test_incident_ownership(client, db_session, monkeypatch):
    """Владение инцидентом (stage-14): чужой аналитик не работает с чужим инцидентом."""
    from app.models import CorrelationRule

    seed_users(db_session)
    db_session.add(
        CorrelationRule(
            name="brute_rule", description="t",
            conditions=[{"field": "event_type", "operator": "like", "value": "auth"}],
            time_window_minutes=5, min_events=1, is_active=True,
        )
    )
    db_session.commit()

    async def fake_analyze(context):
        return {"description": "d", "attack_type": "brute_force", "confidence": 0.9,
                "explanation": "e", "recommended_action": "monitor"}

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)

    # инцидент создаётся свободным (аналитик не назначен)
    client.post(f"{API}/ingest/wazuh", json={
        "timestamp": "2026-11-04T10:00:00Z",
        "rule": {"level": 10, "description": "test", "groups": ["authentication_failed"]},
        "agent": {"id": "001", "name": "test-host"},
        "data": {"srcip": "192.0.2.10", "dstuser": "root"},
        "full_log": "Failed password",
    })

    analyst_token = login(client, "analyst1", "analyst123").json()["access_token"]
    admin_token = login(client, "soc_lead", "soclead123").json()["access_token"]

    detail = client.get(f"{API}/incidents/1", headers=auth_header(admin_token)).json()
    assert detail["analyst"] is None

    # аналитик-1 запускает анализ → инцидент закрепляется за ним
    resp = client.post(f"{API}/incidents/1/analyze", headers=auth_header(analyst_token))
    assert resp.status_code == 200
    detail = client.get(f"{API}/incidents/1", headers=auth_header(admin_token)).json()
    assert detail["analyst"]["username"] == "analyst1"

    # аналитик-2 не может анализировать и менять статус чужого инцидента
    analyst2_token = login(client, "analyst2", "analyst123").json()["access_token"]
    assert client.post(
        f"{API}/incidents/1/analyze", headers=auth_header(analyst2_token)
    ).status_code == 403
    forbidden = client.patch(
        f"{API}/incidents/1/status", json={"status": "closed"}, headers=auth_header(analyst2_token)
    )
    assert forbidden.status_code == 403
    assert "закреплён" in forbidden.json()["detail"]

    # владелец может менять статус
    assert client.patch(
        f"{API}/incidents/1/status", json={"status": "in_progress"}, headers=auth_header(analyst_token)
    ).status_code == 200

    # админ — исключение: работает с любым инцидентом
    assert client.patch(
        f"{API}/incidents/1/status", json={"status": "closed"}, headers=auth_header(admin_token)
    ).status_code == 200


def test_unassigned_incident_self_assign_on_status(client, db_session):
    """Незакреплённый инцидент закрепляется за тем, кто первым сменил статус."""
    from app.models import CorrelationRule

    seed_users(db_session)
    db_session.add(
        CorrelationRule(
            name="brute_rule", description="t",
            conditions=[{"field": "event_type", "operator": "like", "value": "auth"}],
            time_window_minutes=5, min_events=1, is_active=True,
        )
    )
    db_session.commit()
    client.post(f"{API}/ingest/wazuh", json={
        "timestamp": "2026-11-04T10:00:00Z",
        "rule": {"level": 5, "description": "test", "groups": ["authentication_failed"]},
        "agent": {"id": "001", "name": "test-host"},
        "data": {"srcip": "192.0.2.10", "dstuser": "root"},
        "full_log": "Failed password",
    })

    analyst_token = login(client, "analyst1", "analyst123").json()["access_token"]
    assert client.patch(
        f"{API}/incidents/1/status", json={"status": "in_progress"}, headers=auth_header(analyst_token)
    ).status_code == 200
    admin_token = login(client, "soc_lead", "soclead123").json()["access_token"]
    detail = client.get(f"{API}/incidents/1", headers=auth_header(admin_token)).json()
    assert detail["analyst"]["username"] == "analyst1"


# ---------------------------------------------------------------------------
# Владение инцидентом и админ (stage-16): свободный инцидент закрепляется
# и за админом, но чужое владение не перехватывается
# ---------------------------------------------------------------------------
def test_admin_self_assigns_unassigned_incident(client, db_session):
    """Админ (soc_lead) берёт свободный инцидент в работу — назначение на нём (stage-16)."""
    from app.models import CorrelationRule

    seed_users(db_session)
    db_session.add(
        CorrelationRule(
            name="brute_rule", description="t",
            conditions=[{"field": "event_type", "operator": "like", "value": "auth"}],
            time_window_minutes=5, min_events=1, is_active=True,
        )
    )
    db_session.commit()
    client.post(f"{API}/ingest/wazuh", json={
        "timestamp": "2026-11-04T10:00:00Z",
        "rule": {"level": 5, "description": "test", "groups": ["authentication_failed"]},
        "agent": {"id": "001", "name": "test-host"},
        "data": {"srcip": "192.0.2.10", "dstuser": "root"},
        "full_log": "Failed password",
    })

    admin_token = login(client, "soc_lead", "soclead123").json()["access_token"]
    resp = client.patch(
        f"{API}/incidents/1/status", json={"status": "in_progress"},
        headers=auth_header(admin_token),
    )
    assert resp.status_code == 200
    assert resp.json()["analyst"]["username"] == "soc_lead"
    assert resp.json()["analyst"]["role"] == "admin"

    # закрепление сохранилось: повторный GET показывает того же владельца
    detail = client.get(f"{API}/incidents/1", headers=auth_header(admin_token)).json()
    assert detail["analyst"]["username"] == "soc_lead"


def test_admin_works_with_assigned_incident_without_takeover(client, db_session):
    """Админ работает с инцидентом, закреплённым за аналитиком, но владение
    не перехватывает (stage-14): операция проходит, analyst_id не меняется."""
    from app.models import CorrelationRule

    seed_users(db_session)
    db_session.add(
        CorrelationRule(
            name="brute_rule", description="t",
            conditions=[{"field": "event_type", "operator": "like", "value": "auth"}],
            time_window_minutes=5, min_events=1, is_active=True,
        )
    )
    db_session.commit()
    client.post(f"{API}/ingest/wazuh", json={
        "timestamp": "2026-11-04T10:00:00Z",
        "rule": {"level": 5, "description": "test", "groups": ["authentication_failed"]},
        "agent": {"id": "001", "name": "test-host"},
        "data": {"srcip": "192.0.2.10", "dstuser": "root"},
        "full_log": "Failed password",
    })

    # аналитик-1 берёт инцидент в работу
    analyst_token = login(client, "analyst1", "analyst123").json()["access_token"]
    assert client.patch(
        f"{API}/incidents/1/status", json={"status": "in_progress"},
        headers=auth_header(analyst_token),
    ).status_code == 200

    # админ меняет статус чужого инцидента — операция разрешена,
    # инцидент остаётся закреплённым за аналитиком
    admin_token = login(client, "soc_lead", "soclead123").json()["access_token"]
    resp = client.patch(
        f"{API}/incidents/1/status", json={"status": "closed"},
        headers=auth_header(admin_token),
    )
    assert resp.status_code == 200
    assert resp.json()["analyst"]["username"] == "analyst1"

    detail = client.get(f"{API}/incidents/1", headers=auth_header(admin_token)).json()
    assert detail["analyst"]["id"] == 1  # analyst1, а не soc_lead
    assert detail["analyst"]["username"] == "analyst1"


def _enable_fixture_triage(db, monkeypatch, tmp_path, wazuh_mock, host, agent_id):
    import json

    from app.config import settings
    from app.models import Asset

    asset = db.query(Asset).filter_by(name=host).one()
    agent = next(item for item in wazuh_mock.agents if item["id"] == agent_id and item["name"] == host)
    agent["os"] = {"platform": "kali"}
    registered = agent.setdefault("dateAdd", "2026-01-02T00:00:00Z")
    root = tmp_path / "fixture-reports"
    root.mkdir(mode=0o700)
    (root / agent_id).mkdir(mode=0o700)
    monkeypatch.setattr(settings, "triage_report_root", str(root))
    monkeypatch.setattr(settings, "triage_allowed_targets", json.dumps({
        str(asset.id): {"asset_name": host, "agent_id": agent_id, "registered_at": registered, "platform": "kali"},
    }))


def test_playbook_description_in_manual_preview_only(client, db_session, engine, monkeypatch, tmp_path, wazuh_mock):
    """Текст playbook доступен в операторском превью, а не как разрешение от модели."""
    from sqlalchemy.orm import sessionmaker

    # фоновый анализ (stage-18) пишет через app.db.SessionLocal — направляем
    # его в тестовую БД, иначе результат не попадёт в изолированную тестовую схему PostgreSQL
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))
    from app.models import Asset, CorrelationRule, Playbook, ResponseAction

    seed_users(db_session)
    db_session.add(Asset(name="test-host", type="server", criticality="medium"))
    db_session.add(
        CorrelationRule(
            name="brute_rule", description="t",
            conditions=[{"field": "event_type", "operator": "like", "value": "auth"}],
            time_window_minutes=5, min_events=1, is_active=True,
        )
    )
    db_session.add(
        Playbook(
            name="collect_evidence", description="Сопоставить тестовые записи",
            trigger_conditions={}, allowed_actions=["collect_evidence"], steps=[], is_active=True,
        )
    )
    db_session.commit()
    _enable_fixture_triage(db_session, monkeypatch, tmp_path, wazuh_mock, "test-host", "099")

    async def fake_analyze(context):
        return {"description": "d", "attack_type": "brute_force", "confidence": 0.9,
                "explanation": "e", "recommended_action": "block_ip"}

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)
    admin_token = login(client, "soc_lead", "soclead123").json()["access_token"]

    client.post(f"{API}/ingest/wazuh", json={
        "timestamp": "2026-11-04T10:00:00Z",
        "rule": {"level": 10, "description": "test", "groups": ["authentication_failed"]},
        "agent": {"id": "099", "name": "test-host"},
        "data": {"srcip": "192.0.2.10", "dstuser": "root"},
        "full_log": "Failed password",
    })
    resp = client.post(f"{API}/incidents/1/analyze", headers=auth_header(admin_token))
    assert resp.status_code == 200 and resp.json()["analysis"]["scheduled"] is True
    detail = client.get(f"{API}/incidents/1", headers=auth_header(admin_token)).json()
    # разбор только проверяет рекомендацию модели (DVE): сценария block_ip нет, поэтому
    # действие заблокировано; ничего не исполнено и описание сценария не подставлено
    results = detail["analyses"][0]["response_raw"]["results"]
    assert [result["action"] for result in results] == ["block_ip"]
    assert all(result["execution"]["executed"] is False for result in results)
    assert results[0]["execution"]["playbook_description"] is None
    assert detail["action_plans"] == []

    # The operator explicitly chooses a permitted passive action independently of the model.
    preview = client.post(
        f"{API}/incidents/1/prepare-action",
        json={"action": "collect_evidence", "analysis_version": detail["analysis_version"]},
        headers=auth_header(admin_token),
    )
    assert preview.status_code == 200
    assert preview.json()["plan"]["action"] == "collect_evidence"
    assert preview.json()["execution"]["playbook_description"] == "Сопоставить тестовые записи"
    assert preview.json()["execution"]["executed"] is False
    assert db_session.query(ResponseAction).count() == 0


def test_execute_action_permissions(client, db_session, monkeypatch, tmp_path, wazuh_mock):
    """Ручной запуск действия (stage-15): владелец-аналитик может, чужой — 403,
    критический актив для аналитика → pending_confirmation, админ подтверждает."""
    from app.models import Asset, CorrelationRule, Incident, Playbook

    seed_users(db_session)
    db_session.add(
        CorrelationRule(
            name="brute_rule", description="t",
            conditions=[{"field": "event_type", "operator": "like", "value": "auth"}],
            time_window_minutes=5, min_events=1, is_active=True,
        )
    )
    db_session.add(Asset(name="mail-prod-01", type="server", criticality="critical"))
    db_session.add(
        Playbook(
            name="block_ip", description="Блокировка IP-адреса",
            trigger_conditions={}, allowed_actions=["block_ip"],
            steps=[{"action": "block_ip", "target": "{{src_ip}}", "tool": "firewall"}],
            is_active=True,
        )
    )
    db_session.add(
        Playbook(
            name="collect_evidence", description="Сбор доказательств",
            trigger_conditions={}, allowed_actions=["collect_evidence"],
            steps=[{"action": "collect_evidence", "target": "{{incident}}", "tool": "audit"}],
            is_active=True,
        )
    )
    db_session.commit()
    _enable_fixture_triage(db_session, monkeypatch, tmp_path, wazuh_mock, "mail-prod-01", "001")

    # инцидент на критическом активе (агент = имя актива из инвентаря)
    client.post(f"{API}/ingest/wazuh", json={
        "timestamp": "2026-11-04T10:00:00Z",
        "rule": {"level": 10, "description": "test", "groups": ["authentication_failed"]},
        "agent": {"id": "001", "name": "mail-prod-01"},
        "data": {"srcip": "192.0.2.10", "dstuser": "root"},
        "full_log": "Failed password",
    })
    # уровень риска фиксирован: block_ip разрешён политикой для critical
    incident = db_session.get(Incident, 1)
    incident.severity = "critical"
    db_session.commit()

    analyst_token = login(client, "analyst1", "analyst123").json()["access_token"]
    analyst2_token = login(client, "analyst2", "analyst123").json()["access_token"]
    admin_token = login(client, "soc_lead", "soclead123").json()["access_token"]

    # Подготовка фиксирует конкретный маршрут, но не отправляет команду.
    base = f"{API}/incidents/1"
    resp = client.post(
        f"{base}/prepare-action",
        json={"action": "block_ip", "analysis_version": 0},
        headers=auth_header(analyst_token),
    )
    assert resp.status_code == 200
    body = resp.json()
    plan = body["plan"]
    assert plan["requires_confirmation"] is True
    assert body["execution"]["executed"] is False
    detail = client.get(base, headers=auth_header(admin_token)).json()
    assert detail["analyst"]["username"] == "analyst1"
    assert detail["action_plans"][0]["id"] == plan["id"]

    # Чужой аналитик не может готовить повторы или подтверждать действие.
    foreign = client.post(
        f"{base}/prepare-action",
        json={"action": "block_ip", "analysis_version": 0},
        headers=auth_header(analyst2_token),
    )
    assert foreign.status_code == 403
    assert "закреплён" in foreign.json()["detail"]
    payload = {"plan_id": plan["id"], "analysis_version": 0, "action": "block_ip"}
    assert client.post(
        f"{base}/confirm-action", json=payload, headers=auth_header(analyst_token),
    ).status_code == 403

    # Админ может подтвердить только этот план; Wazuh замокан.
    resp = client.post(f"{base}/confirm-action", json=payload, headers=auth_header(admin_token))
    assert resp.status_code == 200
    body = resp.json()
    assert body["validation"]["approved"] is True
    assert body["execution"]["executed"] is False
    assert body["execution"]["state"] == "manager_accepted"
    assert body["execution"]["playbook_steps"] == [
        {"action": "block_ip", "target": "{{src_ip}}", "tool": "firewall"}
    ]

    # Для пассивного действия на критическом активе админ не нужен.
    prepared = client.post(
        f"{base}/prepare-action",
        json={"action": "collect_evidence", "analysis_version": 0},
        headers=auth_header(analyst_token),
    )
    assert prepared.status_code == 200
    passive = prepared.json()["plan"]
    assert passive["requires_confirmation"] is False
    resp = client.post(
        f"{base}/execute-action",
        json={"plan_id": passive["id"], "analysis_version": 0, "action": "collect_evidence"},
        headers=auth_header(analyst_token),
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["validation"]["approved"] is True
    assert body["execution"]["executed"] is False
    assert body["execution"]["state"] == "manager_accepted"
