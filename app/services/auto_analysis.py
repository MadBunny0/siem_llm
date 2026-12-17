"""Оркестрация интеллектуального анализа инцидента (§3.3.4 + §3.4) — вынесена
из app/api/routes.py (stage-19).

Контекст → Ollama → Decision Validation Engine → playbook → аудит.
run_auto_analysis — фоновая точка входа (BackgroundTasks из ingest и
POST /incidents/{id}/analyze); _run_incident_analysis — сам конвейер анализа;
_automatic_decision — автозакрытие low-инцидентов (stage-17).

Stage-18 (фидбек): автоанализ и автоконвейер реагирования — только для low
(AUTO_ANALYSIS_LEVELS); critical/high/medium обрабатывает оператор. Ручной
POST /incidents/{id}/analyze выполняется в фоне (ответ scheduled) — синхронный
CPU-инференс упирался в таймаут nginx (504); инференс LLM сериализуется
(LLM_INFERENCE_LOCK) — пачка анализов не душит модель.
"""

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.common import _not_executed, _validate_with_playbook
from app.config import settings
from app.models import Analysis, Incident
from app.services.audit import audit
from app.services.llm import render_full_prompt
from app.services.network_zones import resolve_source_zones
from app.services.notification import notify_analyst
from app.services.response_plans import lock_incident


async def analyze_incident(context: dict) -> dict:
    """Делегат LLM-анализа через модуль-агрегатор app.api.routes (stage-19).

    Тесты подменяют зависимость именно на агрегаторе:
    monkeypatch.setattr("app.api.routes.analyze_incident", fake) — поэтому
    ссылка резолвится в момент вызова, а не при импорте модуля (from-import
    сохранил бы копию ссылки, сделанную до подмены). Импорт внутри функции
    заодно исключает цикл импорта services → api.
    """
    import app.api.routes as routes

    return await routes.analyze_incident(context)


async def run_auto_analysis(incident_id: int, initiated_by: str = "auto_analysis") -> None:
    """Фоновый LLM-анализ инцидента (stage-12): собственная сессия БД, после ответа API.

    Запускается и автоконвейером (ingest — initiated_by="auto_analysis"),
    и ручным POST /incidents/{id}/analyze (stage-18: анализ выполняется в фоне,
    чтобы синхронный CPU-инференс не упирался в таймаут nginx). Автозакрытие
    (_automatic_decision, stage-17) — только для автоконвейера: ручной анализ
    никогда не закрывает инцидент автоматически.
    """
    from app.db import SessionLocal
    import logging

    logger = logging.getLogger("auto_analysis")
    db = SessionLocal()
    try:
        incident = db.get(Incident, incident_id)
        if incident is None:
            logger.warning("auto_analysis: incident %s not found", incident_id)
            return
        result = await _run_incident_analysis(db, incident, initiated_by=initiated_by)
        db.commit()
        if result.get("skipped"):
            logger.info("auto_analysis: incident %s skipped: %s", incident_id, result["skipped"])
        elif "error" not in result:
            logger.info("auto_analysis: incident %s analyzed", incident_id)
    except Exception as exc:  # фон не должен ронять приложение
        db.rollback()
        logger.error("auto_analysis failed for incident %s: %s", incident_id, exc)
    finally:
        db.close()


def _levels(setting_value: str) -> set[str]:
    """Разбор CSV-списка уровней риска (общий для AUTO_ANALYSIS_LEVELS и
    AUTO_CLOSE_LEVELS, stage-19): strip, split по запятой, фильтр пустых,
    lowercase. Множество — как прежде (дубликаты в настройке схлопываются).
    """
    return {
        level.strip().lower()
        for level in setting_value.split(",")
        if level.strip()
    }


def auto_analysis_levels() -> set[str]:
    """Уровни риска, анализируемые LLM автоматически (AUTO_ANALYSIS_LEVELS)."""
    return _levels(settings.auto_analysis_levels or "low")


def auto_close_levels() -> set[str]:
    """Уровни, закрываемые автоматически после успешного автоанализа
    (AUTO_CLOSE_LEVELS, stage-17 — «фильтр автоматического закрытия»).

    Пустая строка/настройка → пустое множество: автозакрытие выключено.
    """
    return _levels(settings.auto_close_levels or "")


def _automatic_decision(
    db: Session, incident: Incident, analysis: Analysis, recommendation: dict, results: list[dict],
) -> None:
    """Apply a verdict while the caller owns the locked incident transaction."""

    def record_decision(state: str, reason: str, detail: str, **extra) -> dict:
        decision = {"state": state, "reason": reason, "detail": detail, **extra}
        raw = dict(analysis.response_raw or {})
        analysis.response_raw = {**raw, "auto_decision": decision}
        return decision

    verdict = recommendation.get("verdict")
    if verdict == "True Positive":
        if incident.severity == "low":
            incident.severity = "medium"
            reason = "Вердикт автоанализа True Positive: критичность повышена с low до medium."
            decision = record_decision(
                "escalated", "llm_verdict_tp", reason, verdict=verdict,
                **{"from": "low", "to": "medium"},
            )
            # Preserve the original calculation and annotate its subsequent decision.
            incident.severity_factors = {**(incident.severity_factors or {}), "auto_decision": decision}
            audit(
                "incident_severity_escalated",
                {**decision, "initiated_by": "auto_close_check", "risk_score": incident.risk_score},
                db=db, incident_id=incident.id,
            )
            notify_analyst(db, incident, "incident_severity_escalated")
        else:
            record_decision("kept_open", "llm_verdict_tp",
                            "Вердикт автоанализа True Positive. Нужна проверка оператора.", verdict=verdict)
        return

    if incident.severity not in auto_close_levels():
        return

    def skip(reason: str, detail: str | None, explanation: str) -> None:
        record_decision("kept_open", reason, explanation, verdict=verdict)
        audit("incident_auto_close_skipped", {"reason": reason, "detail": detail, "verdict": verdict},
              db=db, incident_id=incident.id)

    if incident.analyst_id is not None:
        skip("assigned_to_analyst", incident.analyst.username if incident.analyst else None,
             "Инцидент закреплён за аналитиком и оставлен в работе.")
        return
    for result in results:
        if result["validation"].get("requires_confirmation") or result["execution"].get("mode") == "pending_confirmation":
            skip("action_pending_confirmation", result["action"],
                 "Действие ждёт подтверждения. Инцидент оставлен в работе.")
            return

    valid_action = (
        len(results) == 1 and results[0]["action"] == "valid_action"
        and results[0]["validation"].get("approved") is True
        and results[0]["validation"].get("action") == "valid_action"
    )
    if verdict != "False Positive" and not valid_action:
        skip("verdict_unresolved", None, "Вердикт неокончательный: решение оставлено оператору.")
        return

    reason = "llm_verdict_fp" if verdict == "False Positive" else "validated_valid_action"
    detail = ("Автоанализ явно признал срабатывание ложным." if reason == "llm_verdict_fp"
              else "Политика разрешает единственную рекомендацию о допустимой активности.")
    decision = record_decision("closed", reason, detail, verdict=verdict)
    analysis.response_raw = {**analysis.response_raw, "auto_closed": True}
    incident.status = "closed"
    audit("incident_auto_closed",
          {**decision, "initiated_by": "auto_close", "severity": incident.severity,
           "risk_score": incident.risk_score}, db=db, incident_id=incident.id)
    notify_analyst(db, incident, "incident_auto_closed")


# Ограничение объёма ECS-контекста: маленькой локальной модели (qwen2.5:3b)
# достаточно 800 символов на строковое значение и 6 уровней вложенности.
# Чем меньше промпт, тем быстрее prefill на CPU (stage-18, фидбек про скорость)
_ECS_MAX_DEPTH = 6

# Ключи реального алерта Wazuh, значимые для анализа LLM (stage-24): правило
# источника (level/description/groups/mitre), агент, распознанные данные,
# исходная строка лога, декодер и место обнаружения. Служебные поля менеджера
# (manager, cluster, input, pre_decode, id) отбрасываются — на реальных
# алертах это килобайты шума на событие, доказательств не несущие.
_ECS_KEEP = ("rule", "agent", "data", "full_log", "decoder", "location")


def _curate_ecs(raw: dict) -> dict | None:
    """Белый список полей алерта для контекста LLM (stage-24).

    LLM работает только с сырыми доказательствами источника: разборы и
    вердикты конвейера (сработавшее правило корреляции, severity_factors,
    блок-агрегат siem_assessment — отклонён пользователем в stage-24) в
    ECS событий не подмешиваются — иначе модель повторяла бы вывод
    конвейера, а не анализировала события сама; два независимых мнения
    (SIEM-конвейер и LLM) сводит DVE (§3.4).

    Рассчитанный уровень риска (risk_score/severity) и сведения об активе
    при этом передаются на верхнем уровне контекста СОЗНАТЕЛЬНО — прямое
    требование §3.3.4 (p:86, эталон ВКР; также p:37). Уточнено docs-sync
    2026-11-17 — прежняя формулировка «метрики SIEM не передаются» была
    шире кода и эталона. Не-dict → None."""
    if not isinstance(raw, dict):
        return None
    return {key: raw[key] for key in _ECS_KEEP if key in raw}


def _trim_ecs(raw: dict, max_str: int = 800) -> dict | None:
    """Глубокая копия ECS-JSON события с обрезкой длинных строк (контекст LLM).

    Исходный JSON Wazuh/Elastic (rule, agent, data, full_log) может содержать
    очень длинные значения — для промпта они обрезаются до max_str символов;
    структуры глубже _ECS_MAX_DEPTH уровней отбрасываются. None/не-dict → None.
    """
    def trim(value, depth: int):
        if depth >= _ECS_MAX_DEPTH:
            return None
        if isinstance(value, dict):
            return {key: trim(val, depth + 1) for key, val in value.items()}
        if isinstance(value, list):
            return [trim(item, depth + 1) for item in value]
        if isinstance(value, str):
            return value[:max_str]
        return value

    if not isinstance(raw, dict):
        return None
    return trim(raw, 0)


def _event_recommendations(events) -> list[str]:
    """Рекомендации, имеющиеся в самих событиях, в плоский список строк.

    В raw_data событий ключ "recommendations" — список или строка; пустые и
    отсутствующие значения пропускаются. Подаётся отдельным верхнеуровневым
    ключом контекста: системный промпт LLM просит использовать «рекомендации,
    имеющиеся в самом событии».
    """
    collected: list[str] = []
    for event in events:
        raw = (event.raw_data or {}).get("recommendations")
        if isinstance(raw, list):
            collected.extend(str(item).strip() for item in raw if str(item).strip())
        elif isinstance(raw, str) and raw.strip():
            collected.append(raw.strip())
    return collected


def _status_epoch(status: str, updated_at: datetime) -> tuple[str, datetime]:
    if updated_at.tzinfo is None:
        # SQLite does not round-trip the timezone for this UTC column.
        updated_at = updated_at.replace(tzinfo=timezone.utc)
    return status, updated_at.astimezone(timezone.utc)


async def _run_incident_analysis(
    db: Session,
    incident: Incident,
    initiated_by: str = "manual",
    *,
    expected_status_epoch: tuple[str, datetime] | None = None,
) -> dict:
    """Интеллектуальный анализ инцидента (§3.3.4 + §3.4).

    Контекст → Ollama → Decision Validation Engine → аудит. Результаты
    сохраняются в Analysis (LLMAnalysis); initiated_by: manual | auto_analysis
    (для UI-бейджа, stage-12).

    Stage-23: автоисполнение рекомендаций удалено вместе с режимом симуляции
    (по явной команде пользователя 2026-11-05) — реакция всегда реальная
    (Wazuh active response) и всегда запускается ОПЕРАТОРОМ: анализ любого
    уровня только рекомендует (execution.mode = "manual_run"), playbook
    выполняет оператор кнопкой «▶ Выполнить» → POST /execute-action.
    Заблокированные DVE действия не исполняются (stage-18), отложенные до
    подтверждения ждут администратора (POST /confirm-action). Автозакрытие
    low-инцидентов (_automatic_decision, stage-17) сохранено — закрывается
    статус, реакции не исполняются.
    """
    incident_id = incident.id
    status_epoch = _status_epoch(incident.status, incident.updated_at)
    if expected_status_epoch is not None and _status_epoch(*expected_status_epoch) != status_epoch:
        audit("incident_analysis_skipped",
              {"reason": "incident_status_changed", "original_status": expected_status_epoch[0],
               "current_status": incident.status, "initiated_by": initiated_by},
              db=db, incident_id=incident_id)
        return {"incident_id": incident_id, "skipped": "incident_status_changed"}
    if incident.status == "closed":
        return {"incident_id": incident_id, "skipped": "incident_closed"}
    asset = incident.asset
    # контекст ограничен последними 12 событиями (хронологический порядок):
    # промпт должен целиком помещаться в num_ctx (8192) — переполнение окна
    # приводит к потере контекста и «сдвигу», что бьёт и по качеству, и по
    # скорости инференса (stage-18, фидбек про скорость)
    context_events = sorted(incident.events, key=lambda x: x.timestamp)[-12:]
    context = {
        "incident_id": incident.id,
        "id": incident.id,
        "title": incident.title,
        "description": incident.description,
        "severity": incident.severity,
        "risk_score": incident.risk_score,
        # сведения о защищаемом активе (§3.3.4, p:86)
        "asset": {
            "name": asset.name,
            "type": asset.type,
            "criticality": asset.criticality,
            "network_segment": asset.network_segment,
        } if asset else None,
        # последовательность развития инцидента (§3.3.4, p:86)
        "events": [
            {
                "id": e.id,
                "timestamp": e.timestamp.isoformat(),
                "source": e.source,
                "event_type": e.event_type,
                "user": e.user,
                "src_ip": e.src_ip,
                "message": (e.raw_message or "")[:500],
                # исходный JSON Wazuh/Elastic — только доказательные поля
                # (_curate_ecs, stage-24), длинные строки обрезаются (_trim_ecs)
                "ecs": _trim_ecs(_curate_ecs(e.raw_data)),
            }
            for e in context_events
        ],
        # всего событий в инциденте: в контекст попадают последние 12 — модель
        # должна знать, что перед ней часть доказательств, а не весь набор
        "events_total": len(incident.events),
        # справочник принадлежности источников (правка заказчика №3): по каждому
        # distinct src_ip — зона из network_zones (internal — легитимная активность,
        # external/не найден — внешний). Промпт требует подсветить internal-источник
        # в summary и рекомендовать valid_action вместо блокировки
        "source_zones": resolve_source_zones(
            db, (e.src_ip for e in incident.events)
        ),
        # рекомендации из самих событий (raw_data) — промпт просит учитывать
        # их в рекомендациях для дальнейших действий
        "recommendations": _event_recommendations(context_events),
    }
    prompt_text = render_full_prompt(context)
    # This worker owns a clean session; release its read transaction as well
    # as any locks before the potentially long inference.
    db.rollback()

    try:
        recommendation = await analyze_incident(context)
    except Exception as exc:
        audit("llm_analysis_failed", {"incident_id": incident_id, "error": str(exc)},
              db=db, incident_id=incident_id)
        return {"incident_id": incident_id, "error": f"LLM service unavailable: {exc}"}

    # Coordinate with the operator PATCH and other analysis workers. A stale
    # recommendation must neither reset status nor become the current plan.
    incident = lock_incident(db, incident_id)
    if incident is None:
        return {"incident_id": incident_id, "skipped": "incident_unavailable"}
    if _status_epoch(incident.status, incident.updated_at) != status_epoch:
        audit("incident_analysis_skipped",
              {"reason": "incident_status_changed", "original_status": status_epoch[0],
               "current_status": incident.status, "initiated_by": initiated_by},
              db=db, incident_id=incident_id)
        return {"incident_id": incident_id, "skipped": "incident_status_changed"}

    if "recommended_action" in recommendation and "action" not in recommendation:
        recommendation["action"] = recommendation["recommended_action"]
    if "explanation" in recommendation and "reason" not in recommendation:
        recommendation["reason"] = recommendation["explanation"]

    # Перечень рекомендуемых действий (§3.4, p:15): LLM может вернуть несколько
    # через запятую — каждое проходит DVE и исполняется по порядку (stage-11)
    raw_actions = str(recommendation.get("recommended_action") or "monitor")
    action_list = [a.strip() for a in raw_actions.split(",") if a.strip()] or ["monitor"]
    recommendation["recommended_action"] = ", ".join(action_list)
    recommendation["action"] = action_list[0]

    # Decision Validation Engine (§3.4) для каждого действия:
    # политика уровня риска (из БД) + playbook + актив
    results: list[dict] = []
    pending_any = False
    for action in action_list:
        playbook, validation = _validate_with_playbook(db, incident, action)

        if validation.get("requires_confirmation"):
            # Критический актив: действие отложено до подтверждения администратора
            execution = _not_executed(
                "pending_confirmation", validation["action"], validation["reason"], playbook
            )
            pending_any = True
        elif not validation["approved"]:
            # DVE заблокировал действие (заменил на monitor): ничего не
            # исполняем (stage-18, фидбек). Оператор видит блокировку и причину
            execution = _not_executed("blocked", action, validation["reason"], playbook)
        else:
            # Ручной режим (stage-23): одобренное DVE действие выполняет
            # ОПЕРАТОР кнопкой «▶ Выполнить» (владелец инцидента или админ,
            # POST /execute-action → Wazuh active response) — анализ только
            # рекомендует, реальные реакции не запускаются автоматически
            execution = _not_executed(
                "manual_run", validation["action"], validation["reason"], playbook
            )

        audit("validation_result", validation, db=db, incident_id=incident.id)
        audit(
            "playbook_selected",
            {"playbook": playbook.name if playbook else None, "action": action},
            db=db,
            incident_id=incident.id,
        )
        audit(
            # действие ещё не исполнено — ждёт ручного запуска оператором
            "action_awaiting_manual_run"
            if execution.get("mode") == "manual_run"
            else "action_executed",
            execution,
            db=db,
            incident_id=incident.id,
        )

        results.append({"action": action, "validation": validation, "execution": execution})

    response_transaction = db.get_transaction()
    if pending_any:
        notify_analyst(db, incident, "action_pending_confirmation")
        if db.get_transaction() is not response_transaction:
            raise RuntimeError("Notification preparation invalidated the analysis transaction")

    # Сохранение результатов интеллектуального анализа (модель Analysis / LLMAnalysis)
    # Поля по Таблице 3.1 (§3.2 ВКР): описание, тип атаки, достоверность, обоснование, рекомендации
    analysis = Analysis(
        incident_id=incident.id,
        model=settings.ollama_model,
        prompt=prompt_text,  # реальный текст запроса к LLM (§3.3.4)
        description=recommendation.get("description") or incident.description,
        attack_type=recommendation.get("attack_type"),
        confidence=recommendation.get("confidence"),
        explanation=recommendation.get("explanation") or recommendation.get("reason"),
        # полный перечень действий сохраняется целиком (§3.4, p:15)
        recommended_action=recommendation.get("recommended_action"),
        # полный ответ модели LLM сохраняем в JSON для расследований
        response_raw={
            "recommendation": recommendation,
            "results": results,
            "initiated_by": initiated_by,  # manual | auto_analysis (stage-12)
            # совместимость со старым форматом: первый результат
            "validation": results[0]["validation"],
            "execution": results[0]["execution"],
        },
    )
    analysis.updated_at = datetime.now(timezone.utc)
    db.add(analysis)
    # предполагаемый тип атаки попадает в карточку инцидента (§3.2, p:30)
    incident.attack_type = recommendation.get("attack_type") or incident.attack_type
    incident.status = "in_progress"
    incident.updated_at = datetime.now(timezone.utc)
    if initiated_by == "auto_analysis":
        _automatic_decision(db, incident, analysis, recommendation, results)
        if db.get_transaction() is not response_transaction:
            raise RuntimeError("Automatic decision invalidated the analysis transaction")
    notify_analyst(db, incident, "incident_analyzed")
    if db.get_transaction() is not response_transaction:
        raise RuntimeError("Notification preparation invalidated the analysis transaction")
    db.flush()

    return {
        "incident_id": incident.id,
        "analysis_id": analysis.id,
        "recommendation": recommendation,
        "results": results,
        # совместимость с прежним форматом ответа: первый результат
        "validation": results[0]["validation"],
        "execution": results[0]["execution"],
    }
