"""Analysis-only flow: evidence, LLM, validation and a transactional incident verdict."""

from datetime import datetime, timezone

from httpx import HTTPStatusError, TimeoutException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Analysis, CorrelationRule, Incident
from app.api.common import _not_executed, _validate_with_playbook
from app.services.audit import audit
from app.services.source_alerts import check_source_query
from app.services.llm import LLMResponseValidationError, analyze_incident, render_full_prompt
from app.services.import_policy import check_model_verdict, model_facts
from app.services.llm_contract import ZAI_EVIDENCE_SOURCE, incident_source_cause
from app.services.network_zones import resolve_source_zones
from app.services.response_plans import lock_incident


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
    """Устаревшая настройка для диагностического API; сама не разрешает автозакрытие.
    """
    return _levels(settings.auto_close_levels or "")


def _independent_review() -> dict:
    return {
        "state": "kept_open", "reason": "independent_authorization_missing", "verdict": "Pending",
        "detail": "Независимого подтверждения для автоматического решения нет. "
                  "Инцидент оставлен открытым: решение принимает оператор.",
    }


def _save_full_analysis(
    db: Session, incident: Incident, recommendation: dict, prompt_text: str,
    initiated_by: str, job_id: int | None,
) -> dict:
    """Полный разбор medium / high / critical — как в прежних версиях (§3.3.4, §3.4).

    Модель даёт вердикт, разбор и рекомендации; DVE проверяет каждую рекомендацию
    (политика уровня, playbook, критичность актива). Анализ только рекомендует:
    запуск любого действия — оператором, автоматических решений здесь нет.
    """
    if "recommended_action" in recommendation and "action" not in recommendation:
        recommendation["action"] = recommendation["recommended_action"]
    if "explanation" in recommendation and "reason" not in recommendation:
        recommendation["reason"] = recommendation["explanation"]
    action_list = [part.strip() for part in str(recommendation.get("recommended_action") or "monitor").split(",")
                   if part.strip()] or ["monitor"]
    recommendation["recommended_action"] = ", ".join(action_list)
    recommendation["action"] = action_list[0]

    results: list[dict] = []
    for action in action_list:
        playbook, validation = _validate_with_playbook(db, incident, action)
        if validation.get("requires_confirmation"):
            # Отложено до подтверждения администратора (POST /confirm-action).
            mode = "pending_confirmation"
        elif not validation["approved"]:
            # DVE заблокировал: оператор видит блокировку и причину, ничего не исполняется.
            mode = "blocked"
        else:
            # Ручной режим: одобренное DVE действие запускает оператор кнопкой.
            mode = "manual_run"
        # Для заблокированного показываем исходное действие: оператор видит, что именно отклонено.
        execution = _not_executed(mode, action if mode == "blocked" else validation["action"],
                                  validation["reason"], playbook)
        audit("validation_result", validation, db=db, incident_id=incident.id)
        audit("playbook_selected", {"playbook": playbook.name if playbook else None, "action": action},
              db=db, incident_id=incident.id)
        audit("action_awaiting_manual_run" if mode == "manual_run" else "action_executed",
              execution, db=db, incident_id=incident.id)
        results.append({"action": action, "validation": validation, "execution": execution})

    analysis = Analysis(
        incident_id=incident.id,
        model=settings.ollama_model,
        prompt=prompt_text,
        description=recommendation.get("description") or incident.description,
        attack_type=recommendation.get("attack_type"),
        confidence=recommendation.get("confidence"),
        explanation=recommendation.get("explanation") or recommendation.get("reason"),
        # полный перечень действий сохраняется целиком (§3.4)
        recommended_action=recommendation.get("recommended_action"),
        response_raw={
            "recommendation": recommendation, "results": results, "initiated_by": initiated_by,
            # совместимость с прежним форматом: первый результат
            "validation": results[0]["validation"], "execution": results[0]["execution"],
        },
    )
    analysis.updated_at = datetime.now(timezone.utc)
    db.add(analysis)
    incident.attack_type = recommendation.get("attack_type") or incident.attack_type
    incident.status = "in_progress"
    incident.updated_at = datetime.now(timezone.utc)
    audit("incident_analyzed", {"initiated_by": initiated_by, "job_id": job_id,
                                "analysis_source": "full_analysis", "verdict": recommendation.get("verdict")},
          db=db, incident_id=incident.id)
    db.flush()
    return {"incident_id": incident.id, "analysis_id": analysis.id,
            "recommendation": recommendation, "results": results,
            "validation": results[0]["validation"], "execution": results[0]["execution"]}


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


_SOURCE_ALERT_FIELDS = ("query", "message", "event.original", "note", "title", "risk_score", "severity")


def _source_alert_context(raw: dict) -> dict:
    """Keep the upstream rule and rating separate from the SIEM assessment."""
    if not isinstance(raw, dict):
        return {}
    if "query" not in raw:
        return {}

    source_alert = {
        key: raw[key][:6000] for key in _SOURCE_ALERT_FIELDS if isinstance(raw.get(key), str)
    }
    if type(raw.get("risk_score")) in (int, float):
        source_alert["risk_score"] = raw["risk_score"]
    if "event.original" not in source_alert:
        original = raw.get("event")
        if isinstance(original, dict) and isinstance(original.get("original"), str):
            source_alert["event.original"] = original["original"][:6000]
    return {"source_alert": source_alert, "raw_event": raw, "source_check": check_source_query(raw)}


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
        # Treat naive timestamps as UTC when supplied by in-memory callers.
        updated_at = updated_at.replace(tzinfo=timezone.utc)
    return status, updated_at.astimezone(timezone.utc)


async def _run_incident_analysis(
    db: Session,
    incident: Incident,
    initiated_by: str = "manual",
    *,
    expected_status_epoch: tuple[str, datetime] | None = None,
    job_id: int | None = None,
) -> dict:
    """Persist a versioned advisory result; only independent policy/operator may decide."""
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
    anchor = (incident.severity_factors or {}).get("formation_anchor_event_id")
    ordered = sorted(incident.events, key=lambda event: (event.timestamp, event.id))
    context_events = ordered[-12:]
    if type(anchor) is int and not any(event.id == anchor for event in context_events):
        trigger = next((event for event in ordered if event.id == anchor), None)
        if trigger is not None:
            context_events = [trigger, *context_events[-11:]]
    context = {
        "incident_id": incident.id,
        "id": incident.id,
        "title": incident.title,
        "description": incident.description,
        "severity": incident.severity,
        "risk_score": incident.risk_score,
        "formation_anchor_event_id": anchor,
        "import_policy_facts": model_facts(context_events, incident.asset_id),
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
                **_source_alert_context(e.raw_data),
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

    def fail(code: str, message: str, status: int | None = None) -> dict:
        # Do not log provider output, URL, credentials or exception text.
        details = {"incident_id": incident_id, "job_id": job_id, "reason": code,
                   "error": message, "display_mode": "source_evidence_only"}
        if status is not None:
            details["http_status"] = status
        audit("llm_analysis_failed", details, db=db, incident_id=incident_id)
        return {"incident_id": incident_id, "error_code": code, "error": message}

    try:
        recommendation = await analyze_incident(context)
    except LLMResponseValidationError:
        return fail("invalid_model_response",
                    "Некорректная структура ответа модели. Результат не применён.")
    except TimeoutException:
        return fail("model_response_timeout",
                    "Модель не ответила за отведённое время. Результат не применён.")
    except Exception as exc:
        status = exc.response.status_code if isinstance(exc, HTTPStatusError) else None
        return fail("model_provider_error", "Не удалось получить ответ от сервиса модели.", status)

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

    source_alert_evidence = [
        {"event_id": entry["id"], **entry["source_check"]}
        for entry in context["events"] if "source_check" in entry
    ]
    if source_alert_evidence:
        recommendation["source_alert_evidence"] = source_alert_evidence

    if incident.severity != "low":
        # Механизм автоанализа с автоповышением — только для low. Остальные уровни
        # получают полный разбор: вердикт, разбор команд, рекомендации и проверка DVE.
        recommendation.pop("assessment", None)
        return _save_full_analysis(db, incident, recommendation, prompt_text, initiated_by, job_id)

    assessment = recommendation.pop("assessment", None)
    if assessment is None:
        # External provider output is explicitly advisory, not operational authority.
        assessment = {"source": "unverified_provider_v1", "model_output": dict(recommendation)}
    assessment["source_reported_cause"] = incident_source_cause(incident.events, incident.severity_factors)
    decision = _independent_review()
    promotion = None
    if assessment["source"] == ZAI_EVIDENCE_SOURCE:
        rule = db.get(CorrelationRule, incident.rule_id) if incident.rule_id is not None else None
        proof = check_model_verdict(incident, rule, assessment["model_output"])
        assessment["evidence_check"] = proof
        if proof["state"] == "confirmed" and incident.severity == "low":
            promotion = {
                "state": "escalated", "reason": "data_supported_true_positive",
                "verdict": "True Positive", "from": "low", "to": "medium",
                "detail": "Low → Medium: SIEM сверила отказ валидации и последующую запись одной партии. Инцидент остаётся открытым.",
                "evidence_event_ids": proof["evidence_event_ids"],
                "rule_id": proof["rule_id"], "rule": proof["rule"], "asset_id": proof["asset_id"],
                "facts": proof["facts"],
            }
            factors = incident.severity_factors or {}
            incident.severity_factors = {
                **factors, "computed_severity": factors.get("computed_severity") or "low",
                "severity": "medium", "auto_decision": promotion,
            }
            incident.severity = "medium"
            decision = promotion
    # Проверенный вердикт GLM остаётся консультативной рекомендацией аналитику;
    # auto_decision ниже — независимое решение системы, оно от вердикта модели не зависит.
    advisory = recommendation.get("verdict") if assessment["source"] == ZAI_EVIDENCE_SOURCE else None
    recommendation.update({"verdict": advisory or decision["verdict"], "recommended_action": None, "action": None})

    analysis = Analysis(
        incident_id=incident.id,
        model=settings.ollama_model,
        prompt=prompt_text,
        description=recommendation.get("description") or incident.description,
        attack_type=recommendation.get("attack_type"),  # advisory per-analysis metadata
        confidence=recommendation.get("confidence"),
        explanation=recommendation.get("explanation") or recommendation.get("reason"),
        recommended_action=None,
        response_raw={"recommendation": recommendation, "results": [],
                      "initiated_by": initiated_by, "assessment": assessment,
                      "auto_decision": decision},
    )
    analysis.updated_at = datetime.now(timezone.utc)
    db.add(analysis)
    incident.status = "in_progress"
    incident.updated_at = datetime.now(timezone.utc)
    # No response plan is proposed. Numeric risk and detection type remain deterministic.
    db.flush()
    if promotion is not None:
        audit("incident_severity_escalated", {"job_id": job_id, "analysis_id": analysis.id, **promotion},
              db=db, incident_id=incident.id)
    if initiated_by == "auto_analysis":
        audit("incident_auto_close_skipped", {"job_id": job_id, **decision}, db=db, incident_id=incident.id)
    audit("incident_analyzed", {"initiated_by": initiated_by, "job_id": job_id,
                                "analysis_source": assessment["source"], "verdict": decision["verdict"]},
          db=db, incident_id=incident.id)
    db.flush()

    return {"incident_id": incident.id, "analysis_id": analysis.id,
            "recommendation": recommendation, "results": [], "validation": None, "execution": None}
