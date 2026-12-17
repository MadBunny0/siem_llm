"""Тесты REST API (app/api/routes.py) через fastapi.testclient.TestClient.

Каждый тест использует собственную схему PostgreSQL. Приложение и
тестовая сессия подключаются к ней через разные сессии SQLAlchemy.
Внешние зависимости изолируются:
- settings.auto_analysis=False — ингест не запускает LLM-анализ;
- Wazuh Manager API подменяется фейком на httpx.MockTransport (общий с
  test_execution.py) — реакции execute-action/confirm-action проходят
  весь реальный конвейер доставки AR-команды без сети;
- app.services.auto_analysis.analyze_incident подменяется фейковой async-функцией;
- get_current_user подменяется фейковым админом (механика JWT тестируется
  отдельно в test_auth.py);
- app.db.SessionLocal подменяется сессией тестовой БД — фоновые задачи
  (очередь: автоанализ и ручной POST /analyze, stage-18) пишут
  в ту же базу.
"""

from datetime import datetime, timezone

import pytest

from app.config import settings
from app.main import app
from app.models import User
from app.services.auth import get_current_user

API = "/api/v1"


def make_alert(**overrides):
    """Тестовый алерт Wazuh (формат POST /api/v1/ingest/wazuh)."""
    alert = {
        "timestamp": "2026-01-01T10:00:00Z",
        "rule": {
            "level": 10,
            "description": "test",
            "groups": ["authentication_failed"],
        },
        "agent": {"id": "001", "name": "test-host"},
        "data": {"srcip": "192.0.2.10", "dstuser": "root"},
        "full_log": "Failed password",
    }
    alert.update(overrides)
    return alert


def prepare_response(client, incident_id, action, **kwargs):
    base = f"{API}/incidents/{incident_id}"
    version = client.get(base, **kwargs).json()["analysis_version"]
    return client.post(
        f"{base}/prepare-action", json={"action": action, "analysis_version": version},
        **kwargs,
    )


def submit_response(client, incident_id, plan, **kwargs):
    route = "confirm-action" if plan["requires_confirmation"] else "execute-action"
    return client.post(
        f"{API}/incidents/{incident_id}/{route}",
        json={"plan_id": plan["id"], "analysis_version": plan["analysis_version"],
              "action": plan["action"]},
        **kwargs,
    )


def make_response_alert(**overrides):
    """Match the explicit responder ID in the test Wazuh registry."""
    return make_alert(**({"agent": {"id": "099", "name": "test-host"}} | overrides))


@pytest.fixture
def client(client, db_session):
    """Mock authentication with an actor that exists for PostgreSQL foreign keys."""
    actor = User(username="tester", role="admin", password_hash="synthetic")
    db_session.add(actor)
    db_session.commit()
    assert actor.id == 1
    app.dependency_overrides[get_current_user] = lambda: User(
        id=1, username="tester", role="admin"
    )
    yield client


@pytest.fixture
def response_reviewers(db_session):
    """Persist the analysts referenced by the role/approval tests."""
    db_session.add_all([
        User(id=2, username="analyst1", role="analyst", password_hash="synthetic"),
        User(id=3, username="analyst2", role="analyst", password_hash="synthetic"),
    ])
    db_session.commit()


@pytest.fixture(autouse=True)
def wazuh_mock_autouse(wazuh_mock):
    """Автоподмена Wazuh API во всех тестах модуля — общая фикстура wazuh_mock
    из conftest.py (до legacy-cleanup модуль держал собственный дубликат)."""
    return wazuh_mock


def seed_rule(db_session, name="brute_rule", **overrides):
    """Создание активного правила корреляции напрямую в тестовой БД."""
    from app.models import CorrelationRule

    params = dict(
        name=name,
        description="тестовое правило",
        conditions=[{"field": "event_type", "operator": "like", "value": "auth"}],
        time_window_minutes=5,
        min_events=1,
        priority=1,
        is_active=True,
    )
    params.update(overrides)
    rule = CorrelationRule(**params)
    db_session.add(rule)
    db_session.commit()
    return rule


FROZEN_NOW = datetime(2026, 5, 1, 12, 0, tzinfo=timezone.utc)


def test_health(client):
    """GET /api/v1/health — сервис и БД доступны; настройки автообработки."""
    resp = client.get(f"{API}/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["database"] == "ok"
    # stage-18: автоанализ и автоконвейер — только low; «фильтр автозакрытия»
    assert data["auto_analysis_levels"] == ["low"]
    assert data["auto_close_levels"] == ["low"]


def test_ingest_without_rules(client):
    """Без правил корреляции событие сохраняется, инцидент не создаётся."""
    resp = client.post(f"{API}/ingest/wazuh", json=make_alert())
    assert resp.status_code == 200
    data = resp.json()
    assert data["correlated"] is False
    assert data["incident_id"] is None
    assert data["related_events"] == 0


def test_ingest_creates_incident_on_rule(client, db_session):
    """При сработавшем правиле формируется инцидент с риском и severity."""
    seed_rule(db_session)
    resp = client.post(f"{API}/ingest/wazuh", json=make_alert())
    assert resp.status_code == 200
    data = resp.json()
    assert data["correlated"] is True
    assert data["incident_id"] is not None
    assert data["rule"] == "brute_rule"
    assert isinstance(data["risk_score"], int)
    assert data["severity"] in ("low", "medium", "high", "critical")


def test_ingest_repeated_event_updates_incident(client, db_session):
    """Повторный аналогичный алерт попадает в тот же инцидент."""
    seed_rule(db_session)
    first = client.post(f"{API}/ingest/wazuh", json=make_alert()).json()
    second = client.post(f"{API}/ingest/wazuh", json=make_alert()).json()

    assert first["correlated"] is True
    assert second["correlated"] is True
    assert second["incident_id"] == first["incident_id"]
    assert second["related_events"] >= 1


def test_get_incidents(client, db_session):
    """GET /api/v1/incidents — список с полями severity, risk_score, asset."""
    seed_rule(db_session)
    client.post(f"{API}/ingest/wazuh", json=make_alert())

    resp = client.get(f"{API}/incidents")
    assert resp.status_code == 200
    items = resp.json()
    assert len(items) == 1
    item = items[0]
    assert "severity" in item
    assert "risk_score" in item
    assert "asset" in item


def test_get_incident_detail(client, db_session):
    """GET /api/v1/incidents/{id} — детали с events и analyses; 404 без инцидента."""
    seed_rule(db_session)
    incident_id = client.post(f"{API}/ingest/wazuh", json=make_alert()).json()["incident_id"]

    resp = client.get(f"{API}/incidents/{incident_id}")
    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == incident_id
    assert len(data["events"]) >= 1  # событие, породившее инцидент
    assert data["analyses"] == []    # анализ ещё не запускался

    missing = client.get(f"{API}/incidents/99999")
    assert missing.status_code == 404


def test_patch_incident_status(client, db_session):
    """PATCH /api/v1/incidents/{id}/status — смена статуса, 422 и 404."""
    seed_rule(db_session)
    incident_id = client.post(f"{API}/ingest/wazuh", json=make_alert()).json()["incident_id"]

    resp = client.patch(
        f"{API}/incidents/{incident_id}/status", json={"status": "closed"}
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "closed"

    invalid = client.patch(
        f"{API}/incidents/{incident_id}/status", json={"status": "archived"}
    )
    assert invalid.status_code == 422

    missing = client.patch(f"{API}/incidents/99999/status", json={"status": "closed"})
    assert missing.status_code == 404


def assert_scheduled_analysis(data: dict, severity: str | None = None) -> None:
    analysis = data["analysis"]
    assert analysis["scheduled"] is True
    assert isinstance(analysis["job_id"], int) and analysis["job_id"] > 0
    assert analysis["state"] == "queued"
    if severity is not None:
        assert analysis["severity"] == severity


def test_analyze_incident_success(client, db_session, engine, monkeypatch):
    """POST /api/v1/incidents/{id}/analyze — анализ уходит в ФОН (stage-18):
    ответ мгновенный (scheduled), фоновая задача доводит до Analysis с
    initiated_by="manual"; инцидент закреплён и переведён в работу."""
    from sqlalchemy.orm import sessionmaker

    from app.models import Analysis, Incident

    seed_rule(db_session)
    incident_id = client.post(f"{API}/ingest/wazuh", json=make_alert()).json()["incident_id"]

    async def fake_analyze(context):
        # подменяется сам analyze_incident, поэтому возвращаем его контракт —
        # уже нормализованный ответ (attack_type, а не category)
        return {
            "description": "Подбор пароля",
            "attack_type": "brute_force",
            "confidence": 0.9,
            "explanation": "Много неудачных попыток входа",
            "recommended_action": "monitor",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)
    # фоновая задача создаёт свою сессию — направляем её в тестовую БД
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    resp = client.post(f"{API}/incidents/{incident_id}/analyze")
    assert resp.status_code == 200
    assert resp.json()["incident_id"] == incident_id
    assert_scheduled_analysis(resp.json())
    assert resp.json()["job_id"] == resp.json()["analysis"]["job_id"]

    # TestClient выполняет фоновые задачи сразу после ответа — анализ в БД
    analyses = db_session.query(Analysis).filter_by(incident_id=incident_id).all()
    assert len(analyses) == 1
    raw = analyses[0].response_raw
    assert raw["initiated_by"] == "manual"
    assert raw["recommendation"]["attack_type"] == "brute_force"
    assert raw["recommendation"]["recommended_action"] == "monitor"

    # инцидент закреплён за вызвавшим пользователем и в работе;
    # stage-17: high (не из AUTO_CLOSE_LEVELS) — playbook НЕ исполняется
    # автоматически, действие ждёт ручного запуска оператором
    incident = db_session.get(Incident, incident_id)
    assert incident.analyst_id == 1  # фейковый админ из фикстуры client
    assert incident.status == "in_progress"
    assert raw["results"][0]["execution"]["mode"] == "manual_run"
    assert raw["results"][0]["execution"]["executed"] is False

    # результаты анализа доступны в общей статистике качества LLM-модуля
    analyses_api = client.get(f"{API}/analyses").json()
    assert any(a["attack_type"] == "brute_force" for a in analyses_api)

    # аудит: планирование зафиксировано, действие — как ожидающее ручного запуска
    logs = client.get(f"{API}/audit-logs").json()
    assert any(
        a["event_type"] == "incident_analysis_scheduled"
        and a["incident_id"] == incident_id
        and a["details"]["initiated_by"] == "manual"
        and a["details"]["by"] == "tester"
        for a in logs
    )
    assert any(
        a["event_type"] == "action_awaiting_manual_run"
        and a["incident_id"] == incident_id
        and a["details"]["mode"] == "manual_run"
        for a in logs
    )


def test_analysis_context_curated_ecs_and_events_total(client, db_session, engine, monkeypatch):
    """stage-24, принцип «LLM — независимый наблюдатель» (уточнён docs-sync
    2026-11-17): контекст содержит сырые доказательства — служебные поля
    Wazuh-алерта (manager/cluster/input/pre_decode) в ECS не попадают;
    events_total сообщает модели, сколько всего событий в инциденте (в
    контексте — последние 12). Разборы/вердикты конвейера (сработавшее
    правило, severity_factors, блок-агрегат siem_assessment) НЕ передаются —
    иначе модель повторяла бы вывод конвейера. Рассчитанный уровень риска
    (risk_score/severity) и сведения об активе при этом передаются —
    прямое требование §3.3.4 (p:86, эталон ВКР)."""
    from sqlalchemy.orm import sessionmaker

    seed_rule(db_session)
    alert = make_alert()
    alert["manager"] = {"name": "wazuh-manager"}
    alert["cluster"] = {"name": "wazuh", "node": "master"}
    alert["input"] = {"type": "log"}
    alert["pre_decode"] = "(sshd: root) junk"
    alert["decoder"] = {"name": "sshd"}
    alert["location"] = "/var/log/auth.log"
    incident_id = None
    for n in range(2):
        incident_id = client.post(f"{API}/ingest/wazuh", json={**alert, "id": f"synthetic-{n}"}).json()["incident_id"]

    captured = {}

    async def fake_analyze(context):
        captured.update(context)
        return {
            "description": "тест",
            "attack_type": "brute_force",
            "confidence": 0.5,
            "explanation": "тест",
            "recommended_action": "monitor",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)
    # фоновая задача создаёт свою сессию — направляем её в тестовую БД
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    resp = client.post(f"{API}/incidents/{incident_id}/analyze")
    assert resp.status_code == 200

    assert captured, "фейк analyze_incident должен получить контекст"
    assert captured["events_total"] == 2
    events = captured["events"]
    assert len(events) == 2
    for ev in events:
        ecs = ev["ecs"]
        # доказательные поля источника — на месте
        assert ecs["rule"]["groups"] == ["authentication_failed"]
        assert ecs["agent"]["name"] == "test-host"
        assert ecs["data"]["srcip"]
        assert "Failed password" in ecs["full_log"]
        assert ecs["decoder"]["name"] == "sshd"
        assert ecs["location"] == "/var/log/auth.log"
        # служебный шум Wazuh — отброшен
        for junk in ("manager", "cluster", "input", "pre_decode", "id"):
            assert junk not in ecs
    # разборы/вердикты конвейера в контексте нет (независимость наблюдателя)
    assert "siem_assessment" not in captured
    assert "severity_factors" not in captured
    # рассчитанный уровень риска и актив — на месте (§3.3.4, p:86):
    # модель видит предварительную оценку конвейера, но не её разбор
    stored = client.get(f"{API}/incidents/{incident_id}").json()
    assert captured["risk_score"] == stored["risk_score"]
    assert captured["severity"] == stored["severity"]


def test_manual_playbook_execution_for_high(client, db_session, engine, monkeypatch, wazuh_mock):
    """stage-17/23: для инцидента high анализ только рекомендует (manual_run),
    действие выполняет оператор через POST /execute-action — stage-23:
    исполнение всегда реальное. collect_evidence теперь физическое
    (правка заказчика 2026-11-29): AR-команда !collect-evidence.sh на ВМ
    актива + внутренний снимок. Анализ выполняется в фоне (stage-18): POST
    /analyze отвечает scheduled, результат — в БД."""
    from sqlalchemy.orm import sessionmaker

    from app.models import Analysis, Asset

    seed_rule(db_session)
    # актив с агентом (wazuh_mock знает test-host) — иначе real-режим вернёт no_target
    db_session.add(Asset(name="test-host", type="server", criticality="high"))
    db_session.commit()
    incident_id = client.post(f"{API}/ingest/wazuh", json=make_response_alert()).json()["incident_id"]

    async def fake_analyze(context):
        return {
            "description": "Подбор пароля",
            "attack_type": "brute_force",
            "confidence": 0.9,
            "explanation": "Много неудачных попыток входа",
            "recommended_action": "collect_evidence",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    resp = client.post(f"{API}/incidents/{incident_id}/analyze")
    assert resp.status_code == 200
    assert_scheduled_analysis(resp.json())

    raw = db_session.query(Analysis).filter_by(incident_id=incident_id).one().response_raw
    assert raw["results"][0]["execution"]["mode"] == "manual_run"

    assert client.post(
        f"{API}/playbooks",
        json={"name": "collect_evidence", "allowed_actions": ["collect_evidence"]},
    ).status_code in {200, 201}
    prepared = prepare_response(client, incident_id, "collect_evidence")
    assert prepared.status_code == 200
    run = submit_response(client, incident_id, prepared.json()["plan"])
    assert run.status_code == 200
    body = run.json()
    assert body["validation"]["approved"] is True
    # collect_evidence физическое (правка №3, 2026-11-29): AR-команда на ВМ
    # актива + внутренний снимок в реакции
    assert body["execution"]["executed"] is False
    assert body["execution"]["state"] == "manager_accepted"
    assert body["execution"]["mode"] == "real"
    assert body["execution"]["snapshot"]["incident_id"] == incident_id
    requests = [payload for method, path, payload in wazuh_mock.requests
                if method == "PUT" and path.startswith("/active-response")]
    assert len(requests) == 1
    assert requests[0]["command"] == "!collect-evidence.sh"


def test_analyze_incident_llm_unavailable(client, db_session, engine, monkeypatch):
    """POST /analyze — 404 без инцидента; для существующего анализ уходит в
    фон (scheduled, stage-18), фоновая задача фиксирует недоступность LLM в
    аудите (llm_analysis_failed) — сам Analysis не создаётся."""
    from sqlalchemy.orm import sessionmaker

    from app.models import Analysis

    seed_rule(db_session)
    incident_id = client.post(f"{API}/ingest/wazuh", json=make_alert()).json()["incident_id"]

    async def failing_analyze(context):
        raise RuntimeError("connection refused")

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", failing_analyze)
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    missing = client.post(f"{API}/incidents/99999/analyze")
    assert missing.status_code == 404

    resp = client.post(f"{API}/incidents/{incident_id}/analyze")
    assert resp.status_code == 200
    assert_scheduled_analysis(resp.json())

    # фоновая задача отработала: анализа нет (LLM недоступен), ошибка — в аудите
    assert db_session.query(Analysis).filter_by(incident_id=incident_id).count() == 0
    logs = client.get(f"{API}/audit-logs").json()
    assert any(
        a["event_type"] == "llm_analysis_failed" and a["incident_id"] == incident_id
        for a in logs
    )


def test_confirm_action_requires_exact_plan(client, db_session):
    """A missing or body-less approval can never dispatch a reaction."""
    seed_rule(db_session)
    incident_id = client.post(f"{API}/ingest/wazuh", json=make_alert()).json()["incident_id"]
    body = {"plan_id": 1, "analysis_version": 0, "action": "monitor"}
    assert client.post(f"{API}/incidents/99999/confirm-action", json=body).status_code == 404
    assert client.post(f"{API}/incidents/{incident_id}/confirm-action").status_code == 422
    response = client.post(f"{API}/incidents/{incident_id}/confirm-action", json=body)
    assert response.status_code in {404, 409}



def test_confirm_action_after_saved_analysis(client, db_session, engine, monkeypatch, wazuh_mock):
    """Результат реального API отличает одобрение и приём команды от исполнения."""
    from sqlalchemy.orm import sessionmaker

    from app.models import Analysis, Asset

    seed_rule(db_session)
    db_session.add(Asset(name="crit-host", type="server", criticality="critical"))
    db_session.commit()
    incident_id = client.post(
        f"{API}/ingest/wazuh",
        json=make_response_alert(agent={"id": "003", "name": "crit-host"}),
    ).json()["incident_id"]
    client.post(f"{API}/playbooks", json={"name": "block_ip", "allowed_actions": ["block_ip"]})
    # агент у актива есть — AR-команда доставляется (фейк менеджера)
    wazuh_mock.agents.append({"id": "003", "name": "crit-host", "status": "active"})

    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    async def fake_analyze(context):
        return {
            "description": "d",
            "attack_type": "brute_force",
            "confidence": 0.9,
            "explanation": "e",
            "recommended_action": "block_ip",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)

    # ручной анализ (stage-18 — в фоне): block_ip на критическом активе
    # отложен до подтверждения администратора
    resp = client.post(f"{API}/incidents/{incident_id}/analyze")
    assert resp.status_code == 200
    assert_scheduled_analysis(resp.json())
    raw = db_session.query(Analysis).filter_by(incident_id=incident_id).one().response_raw
    assert raw["results"][0]["execution"]["mode"] == "pending_confirmation"

    prepared = prepare_response(client, incident_id, "block_ip")
    assert prepared.status_code == 200
    plan = prepared.json()["plan"]
    assert plan["requires_confirmation"] is True
    assert plan["analysis_version"] == db_session.query(Analysis).filter_by(incident_id=incident_id).one().id

    confirm = submit_response(client, incident_id, plan)
    assert confirm.status_code == 200
    assert confirm.json()["execution"]["state"] == "manager_accepted"
    assert confirm.json()["execution"]["executed"] is False

    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert detail["analysis_version"] == plan["analysis_version"]
    assert not detail["action_plans"]



def test_correlation_rules_crud(client):
    """CRUD правил корреляции: создание, список, обновление, удаление, 404."""
    created = client.post(
        f"{API}/correlation-rules",
        json={
            "name": "r1",
            "description": "тест",
            "conditions": [{"field": "event_type", "operator": "like", "value": "auth"}],
        },
    )
    assert created.status_code in (200, 201)
    rule_id = created.json()["id"]

    names = [r["name"] for r in client.get(f"{API}/correlation-rules").json()]
    assert "r1" in names

    updated = client.put(f"{API}/correlation-rules/{rule_id}", json={"name": "r1b"})
    assert updated.status_code == 200
    names = [r["name"] for r in client.get(f"{API}/correlation-rules").json()]
    assert "r1b" in names
    assert "r1" not in names

    deleted = client.delete(f"{API}/correlation-rules/{rule_id}")
    assert deleted.status_code in (200, 204)
    names = [r["name"] for r in client.get(f"{API}/correlation-rules").json()]
    assert "r1b" not in names

    assert client.delete(f"{API}/correlation-rules/99999").status_code == 404


def test_playbooks_crud(client):
    """CRUD playbook: создание, список, обновление, удаление, 404."""
    created = client.post(
        f"{API}/playbooks",
        json={"name": "p1", "allowed_actions": ["block_ip"]},
    )
    assert created.status_code in (200, 201)
    playbook_id = created.json()["id"]

    names = [p["name"] for p in client.get(f"{API}/playbooks").json()]
    assert "p1" in names

    updated = client.put(f"{API}/playbooks/{playbook_id}", json={"name": "p1b"})
    assert updated.status_code == 200
    names = [p["name"] for p in client.get(f"{API}/playbooks").json()]
    assert "p1b" in names
    assert "p1" not in names

    deleted = client.delete(f"{API}/playbooks/{playbook_id}")
    assert deleted.status_code in (200, 204)
    names = [p["name"] for p in client.get(f"{API}/playbooks").json()]
    assert "p1b" not in names

    assert client.delete(f"{API}/playbooks/99999").status_code == 404


def test_audit_logs_endpoint(client):
    """GET /api/v1/audit-logs — журнал аудита заполняется при ингесте."""
    client.post(f"{API}/ingest/wazuh", json=make_alert())

    resp = client.get(f"{API}/audit-logs", params={"limit": 100})
    assert resp.status_code == 200
    items = resp.json()
    assert len(items) >= 1
    assert all("event_type" in item for item in items)

    # параметр limit ограничивает размер выборки
    limited = client.get(f"{API}/audit-logs", params={"limit": 1})
    assert len(limited.json()) == 1


def test_create_rule_validation(client):
    """POST /api/v1/correlation-rules без обязательного name — 422."""
    resp = client.post(
        f"{API}/correlation-rules",
        json={"conditions": [{"field": "event_type", "operator": "like", "value": "auth"}]},
    )
    assert resp.status_code == 422


def test_correlation_rule_mitre_fields(client):
    """CRUD правил (stage-17): тактика/техника MITRE и флаг поставщика
    сохраняются и отдаются; неизвестная тактика → 422 (Literal-валидация)."""
    created = client.post(
        f"{API}/correlation-rules",
        json={
            "name": "r_mitre",
            "description": "тест",
            "conditions": [{"field": "event_type", "operator": "like", "value": "auth"}],
            "mitre_tactic": "credential_access",
            "mitre_technique": "T1110",
            "escalated_by_vendor": True,
        },
    )
    assert created.status_code in (200, 201)
    body = created.json()
    assert body["mitre_tactic"] == "credential_access"
    assert body["mitre_technique"] == "T1110"
    assert body["escalated_by_vendor"] is True

    rule = next(r for r in client.get(f"{API}/correlation-rules").json() if r["name"] == "r_mitre")
    assert rule["mitre_tactic"] == "credential_access"
    assert rule["mitre_technique"] == "T1110"
    assert rule["escalated_by_vendor"] is True

    # правила без тактик (например, repeated_scan) отдают None/False
    default = client.post(
        f"{API}/correlation-rules",
        json={"name": "r_plain", "conditions": []},
    )
    assert default.status_code in (200, 201)
    plain = default.json()
    assert plain["mitre_tactic"] is None
    assert plain["mitre_technique"] is None
    assert plain["escalated_by_vendor"] is False

    # неизвестная тактика отвергается схемой (FastAPI → 422)
    bad = client.post(
        f"{API}/correlation-rules",
        json={"name": "r_bad", "conditions": [], "mitre_tactic": "hacking"},
    )
    assert bad.status_code == 422


def test_analyze_multiple_actions(client, db_session, engine, monkeypatch):
    """Перечень действий LLM: каждое проходит DVE, в сохранённом анализе —
    список results (stage-11). Анализ выполняется в фоне (stage-18)."""
    from sqlalchemy.orm import sessionmaker

    from app.models import Analysis

    seed_rule(db_session)
    incident_id = client.post(f"{API}/ingest/wazuh", json=make_alert()).json()["incident_id"]

    async def fake_analyze(context):
        return {
            "description": "Подбор пароля",
            "attack_type": "brute_force",
            "confidence": 0.8,
            "explanation": "Серия неудачных входов",
            "recommended_action": "monitor, collect_evidence",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    resp = client.post(f"{API}/incidents/{incident_id}/analyze")
    assert resp.status_code == 200
    assert_scheduled_analysis(resp.json())

    # TestClient выполнил фоновую задачу после ответа — проверяем БД
    raw = db_session.query(Analysis).filter_by(incident_id=incident_id).one().response_raw
    results = raw["results"]
    assert len(results) == 2
    assert [r["action"] for r in results] == ["monitor", "collect_evidence"]
    assert all(r["validation"]["approved"] for r in results)
    # перечень сохранён целиком (§3.4, p:15), а не первое действие
    assert raw["recommendation"]["recommended_action"] == "monitor, collect_evidence"
    analyses = client.get(f"{API}/analyses").json()
    assert any(a["recommended_action"] == "monitor, collect_evidence" for a in analyses)


def test_planned_mode_default_low(client, db_session, monkeypatch):
    """Плановый режим (stage-18, фидбек): дефолт AUTO_ANALYSIS_LEVELS="low" —
    автоанализ и автоконвейер ТОЛЬКО для low; medium/high/critical обрабатывает
    оператор (анализ не планируется вовсе)."""
    from app.models import Asset

    seed_rule(db_session)  # правило без тактики — severity по числовой модели
    db_session.add(Asset(name="crit-host", type="server", criticality="critical"))
    # отдельное правило с тактикой для сценария critical (иначе перебивается
    # brute_rule с равным приоритетом)
    seed_rule(
        db_session, name="cred_rule", mitre_tactic="credential_access",
        conditions=[{"field": "event_type", "operator": "like", "value": "web"}],
    )
    db_session.commit()
    monkeypatch.setattr(settings, "auto_analysis", True)  # default levels = "low"

    async def fake_analyze(context):
        # подстраховка: если что-то unexpectedly уйдёт в автоанализ, тест не
        # должен ходить в реальную сеть
        return {
            "description": "d",
            "attack_type": "brute_force",
            "confidence": 0.9,
            "explanation": "e",
            "recommended_action": "monitor",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)

    # high (level 10 → числовая модель 70) — не анализируется
    high_alert = make_alert(data={"srcip": "192.0.2.11", "dstuser": "u_high"})
    resp_high = client.post(f"{API}/ingest/wazuh", json=high_alert)
    assert resp_high.status_code == 200
    assert resp_high.json()["severity"] == "high"
    assert "analysis" not in resp_high.json()

    # medium (level 7 → 49) — не анализируется
    med_alert = make_alert(
        rule={"level": 7, "description": "test", "groups": ["authentication_failed"]},
        data={"srcip": "192.0.2.12", "dstuser": "u_med"},
    )
    resp_med = client.post(f"{API}/ingest/wazuh", json=med_alert)
    assert resp_med.json()["severity"] == "medium"
    assert "analysis" not in resp_med.json()

    # critical (правило credential_access: high +1 за критичный актив) —
    # stage-18: тоже не анализируется, анализ и playbook делает оператор
    crit_alert = make_alert(
        rule={"level": 10, "description": "test", "groups": ["web"]},
        agent={"id": "003", "name": "crit-host"},
        data={"srcip": "192.0.2.13", "dstuser": "u_crit"},
    )
    resp_crit = client.post(f"{API}/ingest/wazuh", json=crit_alert)
    data_crit = resp_crit.json()
    assert data_crit["severity"] == "critical"
    assert "analysis" not in data_crit
    # инцидент остаётся новым: ничего не анализировалось и не исполнялось
    crit_detail = client.get(f"{API}/incidents/{data_crit['incident_id']}").json()
    assert crit_detail["status"] == "new"
    assert crit_detail["analyses"] == []


def test_planned_mode_levels_include_high(client, db_session, engine, monkeypatch):
    """AUTO_ANALYSIS_LEVELS=critical,high: автоанализ уходит в фон (scheduled),
    фоновая задача с собственной сессией доводит его до Analysis (stage-12)."""
    from sqlalchemy.orm import sessionmaker

    from app.models import Analysis, Incident

    seed_rule(db_session)
    monkeypatch.setattr(settings, "auto_analysis", True)
    monkeypatch.setattr(settings, "auto_analysis_levels", "critical,high")
    # фоновая задача создаёт свою сессию — направляем её в тестовую БД
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    async def fake_analyze(context):
        return {
            "description": "d",
            "attack_type": "brute_force",
            "confidence": 0.9,
            "explanation": "e",
            "recommended_action": "monitor",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)

    resp = client.post(f"{API}/ingest/wazuh", json=make_alert())
    data = resp.json()
    assert data["severity"] == "high"
    assert_scheduled_analysis(data, "high")
    # TestClient выполняет фоновые задачи синхронно после ответа:
    # анализ должен появиться в общей статистике с признаком auto
    analyses = db_session.query(Analysis).all()
    assert len(analyses) == 1
    assert analyses[0].response_raw["initiated_by"] == "auto_analysis"
    # stage-17: high не входит в auto_close_levels ("low") — автозакрытия нет
    incident = db_session.get(Incident, data["incident_id"])
    assert incident.status == "in_progress"
    assert "auto_closed" not in (analyses[0].response_raw or {})


# ---------------------------------------------------------------------------
# Автообработка и автозакрытие low-инцидентов (stage-17)
# ---------------------------------------------------------------------------
def _low_alert(**overrides):
    """Алерт, дающий low-инцидент: правило без тактики, агент вне инвентаря,
    низкий level, группа без опасного типа атаки → числовая модель (fallback) → low."""
    alert = make_alert(
        rule={"level": 1, "description": "test", "groups": ["syslog"]},
    )
    alert.update(overrides)
    return alert


def _seed_low_rule(db_session):
    """Активное правило без тактики под события с группой syslog (low-сценарии)."""
    seed_rule(
        db_session,
        conditions=[{"field": "event_type", "operator": "like", "value": "syslog"}],
    )


def test_auto_analysis_fp_preserves_low_incident_for_operator(client, db_session, engine, monkeypatch):
    """A False Positive from the model is not independent authorization."""
    from sqlalchemy.orm import sessionmaker

    from app.models import Analysis

    _seed_low_rule(db_session)
    monkeypatch.setattr(settings, "auto_analysis", True)  # default levels: low (stage-18)
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    async def fake_analyze(context):
        return {
            "description": "d",
            "attack_type": "scan",
            "confidence": 0.9,
            "explanation": "e",
            "recommended_action": "monitor",
            "verdict": "False Positive",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)

    resp = client.post(f"{API}/ingest/wazuh", json=_low_alert())
    assert resp.status_code == 200
    data = resp.json()
    assert data["severity"] == "low"
    assert_scheduled_analysis(data, "low")

    incident_id = data["incident_id"]
    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert detail["status"] == "in_progress"
    analysis = db_session.query(Analysis).filter_by(incident_id=incident_id).one()
    assert "auto_closed" not in analysis.response_raw
    decision = analysis.response_raw["auto_decision"]
    assert decision["reason"] == "independent_authorization_missing"
    logs = client.get(f"{API}/audit-logs").json()
    assert not any(log["event_type"] == "incident_auto_closed" and log["incident_id"] == incident_id
                   for log in logs)
    skipped = next(log for log in logs if log["event_type"] == "incident_auto_close_skipped"
                   and log["incident_id"] == incident_id)
    assert skipped["details"]["explanation"] == decision["detail"]



def test_auto_analysis_escalates_low_on_tp(client, db_session, engine, monkeypatch):
    """Эскалация критичности (фидбек заказчика 2026-11-18): low-инцидент с
    вердиктом LLM «True Positive» НЕ закрывается автоматически — severity
    поднимается на один уровень (low→medium, меняется только критичность),
    в аудит пишется incident_severity_escalated."""
    from sqlalchemy.orm import sessionmaker

    from app.models import Analysis

    _seed_low_rule(db_session)
    monkeypatch.setattr(settings, "auto_analysis", True)
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    async def fake_analyze(context):
        return {
            "description": "d",
            "attack_type": "scan",
            "confidence": 0.95,
            "explanation": "e",
            "recommended_action": "monitor",
            "verdict": "True Positive",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)

    resp = client.post(f"{API}/ingest/wazuh", json=_low_alert())
    data = resp.json()
    assert data["severity"] == "low"
    incident_id = data["incident_id"]

    detail = client.get(f"{API}/incidents/{incident_id}").json()
    # эскалация: low → medium, меняется только критичность
    assert detail["severity"] == "medium"
    assert detail["status"] == "in_progress"

    analyses = db_session.query(Analysis).filter_by(incident_id=incident_id).all()
    assert len(analyses) == 1
    assert "auto_closed" not in (analyses[0].response_raw or {})

    logs = client.get(f"{API}/audit-logs").json()
    entry = next(a for a in logs if a["event_type"] == "incident_severity_escalated")
    assert entry["incident_id"] == incident_id
    assert entry["details"]["reason"] == "llm_verdict_tp"
    assert entry["details"]["from"] == "low"
    assert entry["details"]["to"] == "medium"

    assert client.get(f"{API}/notifications").json() == []


def test_auto_close_leaves_pending_verdict_open(client, db_session, engine, monkeypatch):
    """Вердикт Pending не является основанием закрытия: решение за оператором."""
    from sqlalchemy.orm import sessionmaker

    _seed_low_rule(db_session)
    monkeypatch.setattr(settings, "auto_analysis", True)
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    async def fake_analyze(context):
        return {
            "description": "d",
            "attack_type": "scan",
            "confidence": 0.9,
            "explanation": "e",
            "recommended_action": "monitor",
            "verdict": "Pending",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)

    resp = client.post(f"{API}/ingest/wazuh", json=_low_alert())
    data = resp.json()
    incident_id = data["incident_id"]
    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert detail["severity"] == "low"
    assert detail["status"] == "in_progress"


def test_incident_tactic_stable_on_foreign_rule_glue(client, db_session, monkeypatch):
    """Стабильность тактики критичности (фидбек заказчика 2026-11-18,
    пункт «проверить правильность расчёта критичности»): инцидент сформирован
    правилом privilege_escalation; доклейка события другого правила
    (authentication_failed, связанность по активу) НЕ меняет тактику в разборе
    критичности — она остаётся по правилу формирования инцидента."""
    seed_rule(
        db_session,
        name="priv_rule",
        conditions=[{"field": "event_type", "operator": "like", "value": "privilege"}],
        mitre_tactic="privilege_escalation",
        mitre_technique="T1068",
    )
    seed_rule(
        db_session,
        name="auth_rule",
        conditions=[{"field": "event_type", "operator": "like", "value": "authentication_failed"}],
        mitre_tactic="credential_access",
    )

    resp1 = client.post(
        f"{API}/ingest/wazuh",
        json=make_alert(rule={"level": 10, "description": "t1", "groups": ["privilege_escalation"]}),
    )
    data1 = resp1.json()
    assert data1["severity"] == "high"  # база privilege_escalation = high
    incident_id = data1["incident_id"]

    # событие другого правила, тот же агент (→ тот же актив, связанность)
    resp2 = client.post(
        f"{API}/ingest/wazuh",
        json=make_alert(rule={"level": 7, "description": "t2", "groups": ["authentication_failed"]}),
    )
    assert resp2.json()["incident_id"] == incident_id  # доклейка в тот же инцидент

    detail = client.get(f"{API}/incidents/{incident_id}").json()
    factors = detail["severity_factors"]
    assert factors["mitre"]["tactic"] == "privilege_escalation"
    assert factors["mitre"]["technique"] == "T1068"
    assert factors["mitre"]["base_severity"] == "high"


def test_close_saves_operator_summary(client, db_session, monkeypatch):
    """Summary при закрытии (фидбек заказчика 2026-11-18): PATCH closed с
    summary сохраняет итоговое резюме оператора в таску; повторное закрытие
    без summary не затирает сохранённое; поле возвращается в карточке."""
    # автоанализ выключен — инцидент остаётся в статусе new для PATCH closed
    monkeypatch.setattr(settings, "auto_analysis", False)
    _seed_low_rule(db_session)

    resp = client.post(f"{API}/ingest/wazuh", json=_low_alert(agent={"id": "002", "name": "plain-host-2"}))
    incident_id = resp.json()["incident_id"]

    summary_text = "Проверено: легитимный скан сканером администратора, инцидент закрыт."
    patched = client.patch(
        f"{API}/incidents/{incident_id}/status",
        json={"status": "closed", "summary": summary_text},
    )
    assert patched.status_code == 200

    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert detail["summary"] == summary_text

    logs = client.get(f"{API}/audit-logs").json()
    entry = next(
        a for a in logs
        if a["event_type"] == "incident_status_changed" and a["incident_id"] == incident_id
    )
    assert entry["details"]["summary_saved"] is True

    # возврат в работу и повторное закрытие без summary — резюме сохраняется
    client.patch(f"{API}/incidents/{incident_id}/status", json={"status": "in_progress"})
    client.patch(f"{API}/incidents/{incident_id}/status", json={"status": "closed"})
    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert detail["summary"] == summary_text


def test_auto_close_skipped_on_pending_confirmation(client, db_session, engine, monkeypatch):
    """Автозакрытие не выполняется при отложенном действии: low-инцидент на
    КРИТИЧЕСКОМ активе, block_ip ждёт подтверждения администратора → инцидент
    остаётся in_progress, пометки auto_closed нет."""
    import asyncio

    from sqlalchemy.orm import sessionmaker

    from tests.conftest import run_analysis_fixture
    from app.models import Analysis, Asset, Incident, Playbook, ValidationPolicy

    _seed_low_rule(db_session)
    asset = Asset(name="crit-db", type="server", criticality="critical")
    db_session.add(asset)
    # политика low обычно не разрешает block_ip — для сценария pending
    # разрешаем явно: DVE доходит до проверки критического актива
    db_session.add(
        ValidationPolicy(severity="low", allowed_actions=["monitor", "collect_evidence", "block_ip"])
    )
    db_session.add(Playbook(
        name="block_ip", description="d", trigger_conditions={},
        allowed_actions=["block_ip"], steps=[],
    ))
    db_session.commit()

    resp = client.post(f"{API}/ingest/wazuh", json=_low_alert(agent={"id": "001", "name": "plain-host"}))
    data = resp.json()
    assert data["severity"] == "low"
    incident_id = data["incident_id"]

    # актив привязывается к инциденту после ингеста (в момент ингеста агент
    # вне инвентаря — иначе числовая модель дала бы не low, а critical)
    incident = db_session.get(Incident, incident_id)
    incident.asset_id = asset.id
    db_session.commit()

    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    async def fake_analyze(context):
        return {
            "description": "d",
            "attack_type": "brute_force",
            "confidence": 0.9,
            "explanation": "e",
            "recommended_action": "block_ip",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)

    # фоновая задача автоанализа запускается напрямую (как из BackgroundTasks)
    asyncio.run(run_analysis_fixture(incident_id))

    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert detail["status"] == "in_progress"  # НЕ closed

    analyses = db_session.query(Analysis).filter_by(incident_id=incident_id).all()
    assert len(analyses) == 1
    assert analyses[0].response_raw["initiated_by"] == "auto_analysis"
    assert "auto_closed" not in analyses[0].response_raw
    # действие действительно отложено до подтверждения администратора
    assert analyses[0].response_raw["execution"]["mode"] == "pending_confirmation"
    # аудита автозакрытия нет, но причина скипа диагностируется в аудите
    # (incident_auto_close_skipped, stage-18)
    logs = client.get(f"{API}/audit-logs").json()
    assert not any(a["event_type"] == "incident_auto_closed" for a in logs)
    skipped = next(a for a in logs if a["event_type"] == "incident_auto_close_skipped")
    assert skipped["incident_id"] == incident_id
    assert skipped["details"]["reason"] == "action_pending_confirmation"
    assert skipped["details"]["detail"] == "block_ip"


def test_auto_close_skipped_on_assigned_analyst(client, db_session, engine, monkeypatch):
    """Автозакрытие не выполняется, если инцидент уже взял аналитик
    (analyst_id заполнен) — инцидент остаётся в работе, причина скипа видна
    в аудите (incident_auto_close_skipped, reason=assigned_to_analyst)."""
    import asyncio

    from sqlalchemy.orm import sessionmaker

    from tests.conftest import run_analysis_fixture
    from app.models import Incident, User

    _seed_low_rule(db_session)
    monkeypatch.setattr(settings, "auto_analysis", False)  # анализ запускаем вручную ниже
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    async def fake_analyze(context):
        return {
            "description": "d",
            "attack_type": "scan",
            "confidence": 0.9,
            "explanation": "e",
            "recommended_action": "monitor",
            "verdict": "False Positive",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)

    data = client.post(f"{API}/ingest/wazuh", json=_low_alert()).json()
    incident_id = data["incident_id"]
    # аналитик взял инцидент в работу до анализа
    db_session.add(User(id=5, username="analyst5", role="analyst", password_hash="x"))
    incident = db_session.get(Incident, incident_id)
    incident.analyst_id = 5
    db_session.commit()

    # фоновая задача автоанализа запускается напрямую (как из BackgroundTasks)
    asyncio.run(run_analysis_fixture(incident_id))

    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert detail["status"] == "in_progress"  # анализ прошёл, закрытия нет

    logs = client.get(f"{API}/audit-logs").json()
    assert not any(a["event_type"] == "incident_auto_closed" for a in logs)
    skipped = next(a for a in logs if a["event_type"] == "incident_auto_close_skipped")
    assert skipped["details"]["reason"] == "assigned_to_analyst"
    assert skipped["details"]["detail"] == "analyst5"  # username аналитика


def test_auto_close_disabled_by_empty_levels(client, db_session, engine, monkeypatch):
    """Пустой AUTO_CLOSE_LEVELS — автозакрытие выключено: low-инцидент
    анализируется, но остаётся in_progress."""
    from sqlalchemy.orm import sessionmaker

    from app.models import Analysis

    _seed_low_rule(db_session)
    monkeypatch.setattr(settings, "auto_analysis", True)
    monkeypatch.setattr(settings, "auto_close_levels", "")
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    async def fake_analyze(context):
        return {
            "description": "d",
            "attack_type": "scan",
            "confidence": 0.9,
            "explanation": "e",
            "recommended_action": "monitor",
            "verdict": "False Positive",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)

    resp = client.post(f"{API}/ingest/wazuh", json=_low_alert())
    data = resp.json()
    assert_scheduled_analysis(data, "low")

    detail = client.get(f"{API}/incidents/{data['incident_id']}").json()
    assert detail["status"] == "in_progress"
    analyses = db_session.query(Analysis).filter_by(incident_id=data["incident_id"]).all()
    assert len(analyses) == 1
    assert "auto_closed" not in analyses[0].response_raw


def test_auto_pipeline_low_blocked_action_without_verdict_stays_open(client, db_session, engine, monkeypatch):
    """Автоконвейер low с действием НЕ по политике (stage-18, фидбек): DVE
    блокирует block_ip для low — ЗАБЛОКИРОВАННОЕ действие не исполняется
    (execution.mode == "blocked", а не simulation playbook'а monitor'а),
    а без явного вердикта инцидент оставлен оператору."""
    from sqlalchemy.orm import sessionmaker

    from app.models import Analysis

    _seed_low_rule(db_session)
    monkeypatch.setattr(settings, "auto_analysis", True)  # default levels: low
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    async def fake_analyze(context):
        # block_ip не входит в политику low → DVE заменяет его на monitor
        return {
            "description": "d",
            "attack_type": "scan",
            "confidence": 0.9,
            "explanation": "e",
            "recommended_action": "block_ip",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)

    resp = client.post(f"{API}/ingest/wazuh", json=_low_alert())
    assert resp.status_code == 200
    data = resp.json()
    assert data["severity"] == "low"
    incident_id = data["incident_id"]

    analyses = db_session.query(Analysis).filter_by(incident_id=incident_id).all()
    assert len(analyses) == 1
    result = analyses[0].response_raw["results"][0]
    assert result["validation"]["approved"] is False
    assert result["execution"]["mode"] == "blocked"  # не simulation!
    # Заблокированное действие не заменяет явный вердикт.
    assert "auto_closed" not in analyses[0].response_raw
    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert detail["status"] == "in_progress"


def test_manual_analysis_does_not_auto_close(client, db_session, engine, monkeypatch):
    """Ручной анализ (POST /analyze → initiated_by="manual") НИКОГДА не
    закрывает инцидент автоматически (stage-17/18): даже low из
    AUTO_CLOSE_LEVELS остаётся in_progress."""
    from sqlalchemy.orm import sessionmaker

    from app.models import Analysis

    _seed_low_rule(db_session)
    # автоконвейер выключен: ингест low-алерта НЕ планирует автоанализ
    # (иначе инцидент закрылся бы автоматически ещё до ручного запуска);
    # POST /analyze планирует анализ независимо от этой настройки
    monkeypatch.setattr(settings, "auto_analysis", False)
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))

    async def fake_analyze(context):
        return {
            "description": "d",
            "attack_type": "scan",
            "confidence": 0.9,
            "explanation": "e",
            "recommended_action": "monitor",
            "verdict": "False Positive",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)

    resp = client.post(f"{API}/ingest/wazuh", json=_low_alert())
    incident_id = resp.json()["incident_id"]

    # POST /analyze планирует фоновый РУЧНОЙ анализ (TestClient отработал его
    # сразу после ответа)
    resp = client.post(f"{API}/incidents/{incident_id}/analyze")
    assert resp.status_code == 200
    assert_scheduled_analysis(resp.json())

    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert detail["status"] == "in_progress"  # НЕ closed

    analyses = db_session.query(Analysis).filter_by(incident_id=incident_id).all()
    assert len(analyses) == 1
    assert analyses[0].response_raw["initiated_by"] == "manual"
    assert "auto_closed" not in analyses[0].response_raw


# ---------------------------------------------------------------------------
# Критичность по матрице MITRE в конвейере ингеста (stage-17)
# ---------------------------------------------------------------------------
def test_ingest_severity_by_mitre_matrix(client, db_session, monkeypatch):
    """Severity по матрице: credential_access (high) на критическом активе →
    critical (high +1), на некритичном → high; basis — в аудите risk_calculated."""
    from app.models import Asset

    db_session.add(Asset(name="crit-host", type="server", criticality="critical"))
    db_session.add(Asset(name="med-host", type="server", criticality="medium"))
    seed_rule(
        db_session, name="cred_rule", mitre_tactic="credential_access",
        mitre_technique="T1110",
        conditions=[{"field": "event_type", "operator": "like", "value": "auth"}],
    )
    db_session.commit()

    # критический актив: high +1 за critical_asset → critical
    crit_alert = make_alert(
        agent={"id": "001", "name": "crit-host"},
        data={"srcip": "192.0.2.21", "dstuser": "svc1"},
    )
    crit = client.post(f"{API}/ingest/wazuh", json=crit_alert).json()
    assert crit["severity"] == "critical"

    # некритичный актив: без повышения → high
    med_alert = make_alert(
        agent={"id": "002", "name": "med-host"},
        data={"srcip": "192.0.2.22", "dstuser": "svc2"},
    )
    med = client.post(f"{API}/ingest/wazuh", json=med_alert).json()
    assert med["severity"] == "high"

    logs = client.get(f"{API}/audit-logs").json()
    risk_logs = [a for a in logs if a["event_type"] == "risk_calculated"]

    crit_log = next(a for a in risk_logs if a["incident_id"] == crit["incident_id"])
    assert crit_log["details"]["severity_basis"] == "mitre_matrix"
    assert crit_log["details"]["mitre_tactic"] == "credential_access"
    assert crit_log["details"]["escalation_reasons"] == ["critical_asset"]
    assert crit_log["details"]["risk_score"] == crit["risk_score"]

    med_log = next(a for a in risk_logs if a["incident_id"] == med["incident_id"])
    assert med_log["details"]["severity_basis"] == "mitre_matrix"
    assert med_log["details"]["escalation_reasons"] == []


def test_ingest_severity_fallback_risk_score(client, db_session):
    """Fallback (stage-17): правило без тактики → severity по числовой модели,
    в аудите risk_calculated — severity_basis="risk_score"."""
    seed_rule(db_session)
    data = client.post(f"{API}/ingest/wazuh", json=make_alert()).json()
    assert data["severity"] == "high"  # level 10 → числовая модель 70 → high

    logs = client.get(f"{API}/audit-logs").json()
    risk_log = next(a for a in logs if a["event_type"] == "risk_calculated")
    assert risk_log["details"]["severity_basis"] == "risk_score"
    assert risk_log["details"]["mitre_tactic"] is None
    assert risk_log["details"]["escalation_reasons"] == []


def test_validation_policy_endpoint(client, db_session):
    """GET /validation-policy — политика DVE из БД (§3.4, p:103)."""
    from app.models import ValidationPolicy

    db_session.add(
        ValidationPolicy(severity="low", allowed_actions=["monitor", "collect_evidence"])
    )
    db_session.commit()

    resp = client.get(f"{API}/validation-policy")
    assert resp.status_code == 200
    policies = {p["severity"]: p["allowed_actions"] for p in resp.json()}
    assert policies["low"] == ["monitor", "collect_evidence"]


def test_incident_description_actualized(client, db_session):
    """Описание инцидента отражает фактическое число событий при обновлении (stage-12)."""
    seed_rule(db_session)
    client.post(f"{API}/ingest/wazuh", json=make_alert(full_log="separate synthetic trigger"))
    client.post(f"{API}/ingest/wazuh", json=make_alert())

    detail = client.get(f"{API}/incidents/1").json()
    assert "2 связанных событий" in detail["description"]
    assert len(detail["events"]) == 2


# ---------------------------------------------------------------------------
# GET /incidents?status=&severity= — мультифильтры списка инцидентов (stage-15)
# ---------------------------------------------------------------------------
def _make_incident(db_session, **overrides):
    """Инцидент напрямую в БД — тесты фильтров без полного конвейера."""
    from app.models import Incident

    params = dict(
        title="incident",
        description="d",
        severity="medium",
        status="new",
        risk_score=50,
        created_at=FROZEN_NOW,
    )
    params.update(overrides)
    incident = Incident(**params)
    db_session.add(incident)
    db_session.commit()
    db_session.refresh(incident)
    return incident


def test_incidents_filters(client, db_session):
    """Фильтры status/severity через запятую: вместе, по одному, пустые."""
    _make_incident(db_session, title="crit-new", severity="critical", status="new",
                   created_at=datetime(2026, 1, 3, tzinfo=timezone.utc))
    _make_incident(db_session, title="high-progress", severity="high", status="in_progress",
                   created_at=datetime(2026, 1, 2, tzinfo=timezone.utc))
    _make_incident(db_session, title="low-closed", severity="low", status="closed",
                   created_at=datetime(2026, 1, 1, tzinfo=timezone.utc))

    # оба параметра вместе
    resp = client.get(f"{API}/incidents",
                      params={"status": "new,in_progress", "severity": "high,critical"})
    assert [i["title"] for i in resp.json()] == ["crit-new", "high-progress"]  # created_at desc

    # по одному
    resp = client.get(f"{API}/incidents", params={"status": "closed"})
    assert [i["title"] for i in resp.json()] == ["low-closed"]
    resp = client.get(f"{API}/incidents", params={"severity": "critical,low"})
    assert {i["title"] for i in resp.json()} == {"crit-new", "low-closed"}

    # пустой/отсутствующий параметр — без фильтра (прежнее поведение)
    assert len(client.get(f"{API}/incidents").json()) == 3
    assert len(client.get(f"{API}/incidents", params={"status": ""}).json()) == 3
    assert len(client.get(f"{API}/incidents", params={"severity": ","}).json()) == 3


def test_incidents_filter_invalid_value(client):
    """Недопустимое значение фильтра → 422 с понятным detail (stage-15)."""
    resp = client.get(f"{API}/incidents", params={"status": "archived"})
    assert resp.status_code == 422
    assert "archived" in resp.json()["detail"]

    resp = client.get(f"{API}/incidents", params={"severity": "ultra"})
    assert resp.status_code == 422
    assert "ultra" in resp.json()["detail"]

    # мусор среди валидных значений тоже отклоняется
    resp = client.get(f"{API}/incidents", params={"status": "new,junk"})
    assert resp.status_code == 422


# ---------------------------------------------------------------------------
# GET /ingest/reference — справочник для формы события Wazuh (stage-15)
# ---------------------------------------------------------------------------
def test_ingest_reference_after_ingest(client, db_session):
    """Справочник собирается из событий, условий правил корреляции и активов."""
    from app.models import Asset, CorrelationRule

    db_session.add(CorrelationRule(
        name="in_rule", description="d",
        conditions=[{"field": "event_type", "operator": "in", "value": ["web", "attack"]}],
        time_window_minutes=5, min_events=2, priority=1, is_active=True,
    ))
    db_session.add(CorrelationRule(
        name="like_rule", description="d",
        conditions=[{"field": "event_type", "operator": "like", "value": "malware"}],
        time_window_minutes=5, min_events=1, priority=1, is_active=True,
    ))
    db_session.add(Asset(name="srv-01", type="server", criticality="critical",
                         network_segment="DMZ", ip_addresses="198.51.100.1"))
    db_session.commit()

    alert_with_rule_id = {
        "timestamp": "2026-01-01T10:00:00Z",
        "rule": {"id": "5710", "level": 10, "description": "sshd: authentication failure",
                 "groups": ["syslog", "sshd", "authentication_failed"]},
        "agent": {"id": "001", "name": "mail-prod-01"},
        "data": {"srcip": "198.51.100.7", "dstuser": "root"},
        "full_log": "Failed password",
    }
    client.post(f"{API}/ingest/wazuh", json=alert_with_rule_id)
    # алерт без rule.id и с другим агентом: правило в справочник не попадает,
    # но группы/агент/пользователь/IP дополняются
    client.post(f"{API}/ingest/wazuh", json=make_alert())
    # повтор правила 5710 с другим уровнем — остаётся первая встреченная запись
    repeat = dict(alert_with_rule_id)
    repeat["rule"] = dict(alert_with_rule_id["rule"], level=5)
    client.post(f"{API}/ingest/wazuh", json=repeat)

    resp = client.get(f"{API}/ingest/reference")
    assert resp.status_code == 200
    ref = resp.json()

    assert ref["rules"] == [{
        "id": "5710", "level": 10, "description": "sshd: authentication failure",
        "groups": ["syslog", "sshd", "authentication_failed"],
    }]
    # группы: из событий + из условий правил (in-список раскрыт)
    assert ref["groups"] == sorted(
        {"syslog", "sshd", "authentication_failed", "web", "attack", "malware"}
    )
    assert ref["agents"] == [
        {"id": "001", "name": "mail-prod-01"}, {"id": "001", "name": "test-host"},
    ]
    assert ref["assets"] == [{
        "name": "srv-01", "type": "server", "criticality": "critical",
        "network_segment": "DMZ", "ip_addresses": "198.51.100.1",
    }]
    assert ref["users"] == ["root"]
    assert ref["src_ips"] == ["192.0.2.10", "198.51.100.7"]


def test_ingest_reference_empty_db(client):
    """Справочник на пустой БД — пустые списки, не 500 (stage-15)."""
    resp = client.get(f"{API}/ingest/reference")
    assert resp.status_code == 200
    assert resp.json() == {
        "rules": [], "groups": [], "agents": [],
        "assets": [], "users": [], "src_ips": [],
    }


def test_execute_action_manual(client, db_session):
    """POST /incidents/{id}/execute-action — ручной запуск действия админом (stage-12)."""
    from app.models import Asset

    seed_rule(db_session)
    # актив с агентом (wazuh_mock знает test-host) — иначе real-режим вернёт no_target
    db_session.add(Asset(name="test-host", type="server", criticality="high"))
    db_session.commit()
    incident_id = client.post(f"{API}/ingest/wazuh", json=make_response_alert()).json()["incident_id"]

    # без зарегистрированного playbook действие блокируется с причиной
    blocked = prepare_response(client, incident_id, "block_ip")
    assert blocked.status_code == 200
    assert blocked.json()["validation"]["approved"] is False
    assert blocked.json()["plan"] is None

    # после регистрации playbook — команда доставляется в Wazuh (фейк, stage-23)
    client.post(f"{API}/playbooks", json={"name": "block_ip", "allowed_actions": ["block_ip"]})
    prepared = prepare_response(client, incident_id, "block_ip")
    assert prepared.status_code == 200
    ok = submit_response(client, incident_id, prepared.json()["plan"])
    assert ok.status_code == 200
    body = ok.json()
    assert body["validation"]["approved"] is True
    assert body["execution"]["mode"] == "real"
    assert body["execution"]["executed"] is False
    assert body["execution"]["state"] == "manager_accepted"
    assert body["action"] == "block_ip"


# ---------------------------------------------------------------------------
# Состояние ручных запусков действий на сервере (stage-18, фидбек):
# incident.manual_actions + POST /reset-actions — состояние кнопок видно
# всем операторам
# ---------------------------------------------------------------------------
def test_execute_action_records_manual_state(client, db_session):
    """Успешный ручной запуск действия сохраняет отметку в
    incident.manual_actions: {mode, at, by, target} — доступно всем операторам
    через GET /incidents/{id}. stage-23: отметка только при доставленной
    AR-команде (Wazuh API — фейк)."""
    from app.models import Asset

    seed_rule(db_session)
    db_session.add(Asset(name="test-host", type="server", criticality="high"))
    db_session.commit()
    incident_id = client.post(f"{API}/ingest/wazuh", json=make_response_alert()).json()["incident_id"]
    client.post(f"{API}/playbooks", json={"name": "block_ip", "allowed_actions": ["block_ip"]})

    prepared = prepare_response(client, incident_id, "block_ip")
    assert prepared.status_code == 200
    resp = submit_response(client, incident_id, prepared.json()["plan"])
    assert resp.status_code == 200
    assert resp.json()["execution"]["mode"] == "real"
    assert resp.json()["execution"]["executed"] is False
    assert resp.json()["execution"]["state"] == "manager_accepted"

    detail = client.get(f"{API}/incidents/{incident_id}").json()
    mark = detail["manual_actions"]["block_ip"]
    assert mark["state"] == "manager_accepted"
    assert mark["by"] == "tester"  # фейковый пользователь из фикстуры client
    assert mark["at"]  # момент запуска зафиксирован
    assert mark["target"] == "192.0.2.10"  # цель реакции (stage-23)


def test_prepare_action_blocked_and_pending_do_not_record(client, db_session, wazuh_mock, response_reviewers):
    """Заблокированное DVE действие и отложенное до подтверждения
    НЕ сохраняют отметку в manual_actions — она пишется только при
    фактическом исполнении (доставленной AR-команде, stage-23)."""
    from app.models import Asset, Playbook

    seed_rule(db_session)

    # blocked: disable_account не входит в политику high
    blocked_id = client.post(
        f"{API}/ingest/wazuh", json=make_alert(data={"srcip": "192.0.2.21", "dstuser": "b"})
    ).json()["incident_id"]
    blocked = prepare_response(client, blocked_id, "disable_account")
    assert blocked.json()["validation"]["approved"] is False
    assert blocked.json()["plan"] is None
    assert not client.get(f"{API}/incidents/{blocked_id}").json()["manual_actions"]

    # pending_confirmation: аналитик + критический актив + block_ip
    db_session.add(Playbook(
        name="block_ip", description="d", trigger_conditions={},
        allowed_actions=["block_ip"], steps=[],
    ))
    asset = Asset(name="crit-db", type="server", criticality="critical")
    db_session.add(asset)
    db_session.commit()
    wazuh_mock.agents.append({"id": "003", "name": "crit-db", "status": "active"})
    pending_id = client.post(
        f"{API}/ingest/wazuh",
        json=make_response_alert(agent={"id": "003", "name": "crit-db"},
                                 data={"srcip": "192.0.2.22", "dstuser": "p"}),
    ).json()["incident_id"]

    app.dependency_overrides[get_current_user] = lambda: User(
        id=2, username="analyst1", role="analyst"
    )
    pending = prepare_response(client, pending_id, "block_ip")
    assert pending.json()["plan"]["requires_confirmation"] is True
    assert not client.get(f"{API}/incidents/{pending_id}").json()["manual_actions"]


def test_reset_actions_audits_accepted_rollback(client, db_session):
    """В журнал попадает запрос отмены, а не неподтверждённый результат."""
    from app.models import Asset

    seed_rule(db_session)
    db_session.add(Asset(name="test-host", type="server", criticality="high"))
    db_session.commit()
    incident_id = client.post(f"{API}/ingest/wazuh", json=make_response_alert()).json()["incident_id"]
    client.post(f"{API}/playbooks", json={"name": "block_ip", "allowed_actions": ["block_ip"]})
    prepared = prepare_response(client, incident_id, "block_ip")
    assert prepared.status_code == 200
    assert submit_response(client, incident_id, prepared.json()["plan"]).status_code == 200

    resp = client.post(f"{API}/incidents/{incident_id}/reset-actions")
    assert resp.status_code == 200
    data = resp.json()
    assert data["reset"] is True
    assert len(data["undo"]) == 1
    assert data["undo"][0]["action"] == "block_ip"
    assert data["undo"][0]["executed"] is False
    assert data["undo"][0]["state"] == "manager_accepted"

    logs = client.get(f"{API}/audit-logs").json()
    entry = next(a for a in logs if a["event_type"] == "incident_actions_reset")
    assert entry["incident_id"] == incident_id
    assert entry["details"]["by"] == "tester"

    # Повторный сброс безопасен; отсутствие повторной команды проверяется отдельно.
    assert client.post(f"{API}/incidents/{incident_id}/reset-actions").status_code == 200


def test_reset_actions_permissions(client, db_session, response_reviewers):
    """Права reset-actions (stage-18): свободный инцидент — любой аналитик,
    владение НЕ захватывается; чужой закреплённый — 403; админ — без
    ограничений; закрытый инцидент — 409 (как у операций реагирования)."""
    from app.models import Asset, Incident

    seed_rule(db_session)
    db_session.add(Asset(name="test-host", type="server", criticality="high"))
    db_session.commit()
    incident_id = client.post(f"{API}/ingest/wazuh", json=make_response_alert()).json()["incident_id"]

    assert client.post(
        f"{API}/playbooks", json={"name": "monitor", "allowed_actions": ["monitor"]},
    ).status_code in {200, 201}

    # Аналитик готовит подтверждаемый план, и инцидент закрепляется за ним.
    app.dependency_overrides[get_current_user] = lambda: User(
        id=2, username="analyst1", role="analyst"
    )
    prepared = prepare_response(client, incident_id, "monitor")
    assert prepared.status_code == 200
    assert submit_response(client, incident_id, prepared.json()["plan"]).status_code == 200
    assert db_session.get(Incident, incident_id).analyst_id == 2

    # чужой закреплённый инцидент: другой аналитик → 403
    app.dependency_overrides[get_current_user] = lambda: User(
        id=3, username="analyst2", role="analyst"
    )
    assert client.post(f"{API}/incidents/{incident_id}/reset-actions").status_code == 403

    # админ работает с любым инцидентом
    app.dependency_overrides[get_current_user] = lambda: User(
        id=1, username="tester", role="admin"
    )
    assert client.post(f"{API}/incidents/{incident_id}/reset-actions").status_code == 200

    # свободный инцидент: сброс доступен любому аналитику, analyst_id не
    # заполняется (assign=False)
    free_id = client.post(
        f"{API}/ingest/wazuh",
        json=make_alert(agent={"id": "098", "name": "other-host"},
                        data={"srcip": "192.0.2.99", "dstuser": "free"}),
    ).json()["incident_id"]
    app.dependency_overrides[get_current_user] = lambda: User(
        id=3, username="analyst2", role="analyst"
    )
    assert client.post(f"{API}/incidents/{free_id}/reset-actions").status_code == 200
    assert db_session.get(Incident, free_id).analyst_id is None

    # закрытый инцидент — 409
    app.dependency_overrides[get_current_user] = lambda: User(
        id=1, username="tester", role="admin"
    )
    assert client.patch(
        f"{API}/incidents/{free_id}/status", json={"status": "closed"}
    ).status_code == 200
    assert client.post(f"{API}/incidents/{free_id}/reset-actions").status_code == 409


# ---------------------------------------------------------------------------
# Закрытый инцидент — операции реагирования запрещены, доступен только
# возврат в работу (stage-16, фидбек)
# ---------------------------------------------------------------------------
def test_closed_incident_allows_only_reopen(client, db_session, engine, monkeypatch):
    """Закрытый инцидент: анализ/действие/подтверждение/сброс действий → 409;
    из статусов доступен только переход в in_progress; после reopen анализ
    работает (в фоне — scheduled)."""
    seed_rule(db_session)
    incident_id = client.post(f"{API}/ingest/wazuh", json=make_alert()).json()["incident_id"]

    # рекомендация с действием — чтобы confirm-action доходил до проверки
    # закрытия, а не падал раньше на «No pending recommendation found» (404)
    from sqlalchemy.orm import sessionmaker

    from app.models import Analysis

    db_session.add(Analysis(
        incident_id=incident_id, model="test-model", prompt="p", description="d",
        recommended_action="monitor",
    ))
    db_session.commit()

    assert client.patch(
        f"{API}/incidents/{incident_id}/status", json={"status": "closed"}
    ).status_code == 200

    base = f"{API}/incidents/{incident_id}"

    # манипуляции с закрытым инцидентом запрещены
    blocked = client.post(f"{base}/analyze")
    assert blocked.status_code == 409
    assert "закрыт" in blocked.json()["detail"]
    version = client.get(base).json()["analysis_version"]
    blocked = client.post(f"{base}/prepare-action",
                          json={"action": "monitor", "analysis_version": version})
    assert blocked.status_code == 409
    assert "закрыт" in blocked.json()["detail"]
    body = {"plan_id": 1, "analysis_version": version, "action": "monitor"}
    for route in ("execute-action", "confirm-action"):
        blocked = client.post(f"{base}/{route}", json=body)
        assert blocked.status_code == 409
        assert "закрыт" in blocked.json()["detail"]

    # из закрытого статуса разрешён только возврат в работу
    assert client.patch(f"{base}/status", json={"status": "new"}).status_code == 409
    assert client.patch(f"{base}/status", json={"status": "closed"}).status_code == 409
    assert client.patch(f"{base}/status", json={"status": "in_progress"}).status_code == 200

    # после возврата в работу анализ снова доступен (LLM замокан — без сети);
    # фоновая задача (stage-18) направляется в тестовую БД
    async def fake_analyze(context):
        return {
            "description": "Подбор пароля",
            "attack_type": "brute_force",
            "confidence": 0.9,
            "explanation": "Много неудачных попыток входа",
            "recommended_action": "monitor",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))
    resp = client.post(f"{base}/analyze")
    assert resp.status_code == 200
    assert_scheduled_analysis(resp.json())


# ---------------------------------------------------------------------------
# Правка заказчика №3 (2026-11-29): справочник подсетей-источников
# ---------------------------------------------------------------------------

def test_incident_detail_source_zones(client, db_session):
    """GET /incidents/{id} отдаёт source_zones: distinct src_ip событий →
    зона из network_zones; источник вне справочника — external («по умолчанию
    недоверенный»)."""
    from app.models import NetworkZone

    db_session.add(NetworkZone(cidr="10.174.20.0/24", name="Внутрикорпоративный скрапер (Web-команда)", zone_type="internal"))
    db_session.add(NetworkZone(cidr="45.139.10.0/24", name="Внешний сегмент (интернет)", zone_type="external"))
    seed_rule(db_session)

    incident_id = client.post(
        f"{API}/ingest/wazuh",
        json=make_alert(data={"srcip": "10.174.20.15", "dstuser": "root"}),
    ).json()["incident_id"]
    # событие того же актива в корреляционном окне — второй источник
    client.post(
        f"{API}/ingest/wazuh",
        json=make_alert(data={"srcip": "10.174.0.50", "dstuser": "root"}),
    )

    detail = client.get(f"{API}/incidents/{incident_id}").json()
    zones = {z["src_ip"]: z for z in detail["source_zones"]}
    assert zones["10.174.20.15"]["zone_type"] == "internal"
    assert zones["10.174.20.15"]["zone_name"] == "Внутрикорпоративный скрапер (Web-команда)"
    assert zones["10.174.20.15"]["cidr"] == "10.174.20.0/24"
    # алиас атакующего (сеть ВМ не внесена в справочник) — внешний
    assert zones["10.174.0.50"] == {
        "src_ip": "10.174.0.50",
        "zone_type": "external",
        "zone_name": None,
        "cidr": None,
    }


def test_analysis_context_includes_source_zones(client, db_session, engine, monkeypatch):
    """Контекст LLM-анализа содержит source_zones (правка №3): модель видит
    принадлежность источников и подсвечивает internal в разборе."""
    from sqlalchemy.orm import sessionmaker

    from app.models import Analysis, NetworkZone

    session_test = sessionmaker(bind=engine)
    with session_test() as s:
        s.add(NetworkZone(cidr="10.174.20.0/24", name="Внутрикорпоративный скрапер (Web-команда)", zone_type="internal"))
        s.commit()

    seed_rule(db_session)
    incident_id = client.post(
        f"{API}/ingest/wazuh",
        json=make_alert(data={"srcip": "10.174.20.15", "dstuser": "root"}),
    ).json()["incident_id"]

    captured = {}

    async def fake_analyze(context):
        captured.update(context)
        return {
            "description": "Разрешённая активность",
            "attack_type": "monitor",
            "confidence": 0.8,
            "explanation": "Источник из внутренней зоны",
            "recommended_action": "valid_action",
        }

    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake_analyze)
    monkeypatch.setattr("app.db.SessionLocal", session_test)
    client.post(f"{API}/incidents/{incident_id}/analyze")

    zones = {z["src_ip"]: z for z in captured["source_zones"]}
    assert zones["10.174.20.15"]["zone_type"] == "internal"

    # valid_action проходит DVE пассивно: одобрен, без исполнения
    analyses = db_session.query(Analysis).filter_by(incident_id=incident_id).all()
    assert len(analyses) == 1
    first_result = analyses[0].response_raw["results"][0]
    assert first_result["action"] == "valid_action"
    assert first_result["validation"]["approved"] is True
    assert first_result["validation"]["action"] == "valid_action"


def test_low_incident_recon_rule(client, db_session):
    """Low-алерт (сценарий 8): recon-событие на некритичном активе → инцидент
    severity=low — тактика reconnaissance даёт low-базу матрицы, актив
    wks-finance-12 (medium) не эскалирует."""
    from app.models import CorrelationRule

    db_session.add(CorrelationRule(
        name="recon_rule_test", description="тест разведки",
        conditions=[{"field": "event_type", "operator": "like", "value": "recon"}],
        time_window_minutes=5, min_events=1, priority=1, is_active=True,
        mitre_tactic="reconnaissance", mitre_technique="T1595",
    ))
    db_session.commit()

    resp = client.post(f"{API}/ingest/wazuh", json=make_alert(
        rule={"level": 3, "description": "test", "groups": ["reconnaissance"]},
        agent={"id": "002", "name": "wks-finance-12"},
        data={"srcip": "45.139.10.77"},
    ))
    body = resp.json()
    assert body["correlated"] is True
    assert body["rule"] == "recon_rule_test"
    assert body["severity"] == "low"


def test_notification_history_remains_accessible(client, db_session):
    from app.models import Notification

    row = Notification(event_type="historical_sample", recipient="synthetic", channel="email",
                       message="Historical record", status="sent")
    db_session.add(row)
    db_session.commit()
    assert any(note["event_type"] == "historical_sample"
               for note in client.get(f"{API}/notifications").json())
