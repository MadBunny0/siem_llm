"""Конвейер приёма события (§3.1–3.3) — вынесен из app/api/routes.py (stage-19).

Этапы обработки события (§3.1, рис. 3.1):
сбор (ingest) → нормализация → привязка актива → корреляция по правилам БД →
оценка риска → [авто]LLM-анализ → Decision Validation Engine → playbook → аудит.

ingest_alert возвращает (result, should_auto_analyze): result — тело ответа
эндпоинта /ingest/wazuh (единственный вход алертов с stage-23 — реальный
поток с wazuh-агентов ВМ; мок-генераторы /demo/* удалены), should_auto_analyze —
запланировать ли фоновый LLM-анализ (auto_analysis включён И severity
инцидента входит в AUTO_ANALYSIS_LEVELS). Вызвавший сам ставит
BackgroundTasks — семантика фонового запуска прежняя (stage-12); служебный
ключ _auto_analysis_incident_id в result больше не кладётся.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.config import settings
from app.models import Asset, CorrelationRule, Event, Incident
from app.services.assets import resolve_asset_id
from app.services.audit import audit
from app.services.auto_analysis import auto_analysis_levels
from app.services.correlation import (
    correlation_confidence_for,
    create_or_update_incident,
    evaluate_correlation,
    formation_evidence,
)
from app.services.criticality import MITRE_TACTIC_SEVERITY, derive_severity_detail
from app.services.normalization import normalize_wazuh
from app.services.notification import notify_analyst
from app.services.risk import calculate_risk_detail, score_to_severity


def ingest_alert(db: Session, alert_payload: dict, *, commit: bool = True) -> tuple[dict, bool]:
    """Полный конвейер обработки одного алерта (используется ingest и мок-сценарии).

    Возвращает (result, should_auto_analyze) — см. docstring модуля.
    """
    # 1. Нормализация (§3.3.1)
    normalized = normalize_wazuh(alert_payload)

    # 2. Защищаемый актив определяется явным именем агента. Поле source
    # для событий без имени может содержать IP участника и для привязки не подходит.
    agent = alert_payload.get("agent")
    agent_name = agent.get("name") if isinstance(agent, dict) else None
    normalized["asset_id"] = resolve_asset_id(db, agent_name)

    event = Event(
        timestamp=normalized["timestamp"],
        source=normalized["source"],
        event_type=normalized["event_type"],
        user=normalized.get("user"),
        src_ip=normalized.get("src_ip"),
        asset_id=normalized.get("asset_id"),
        criticality_level=normalized.get("criticality_level"),
        raw_message=normalized.get("raw_message"),
        raw_data=normalized["raw_data"],
    )
    db.add(event)
    db.flush()

    audit(
        "event_ingested",
        {"event_id": event.id, "source": event.source},
        db=db,
        event_id=event.id,
    )
    audit(
        "normalized",
        {
            "event_id": event.id,
            "event_type": event.event_type,
            "src_ip": event.src_ip,
            "user": event.user,
            "asset_id": event.asset_id,
            "criticality_level": event.criticality_level,
        },
        db=db,
        event_id=event.id,
    )

    # 3. Корреляция по правилам из БД (§3.3.2)
    rule, related, _ = evaluate_correlation(db, event)

    if rule is None:
        # Инцидент не формируется: событие сохраняется в БД до появления
        # дополнительных событий, позволяющих выполнить корреляцию (§3.3.2, p:60)
        audit(
            "event_stored",
            {"event_id": event.id, "reason": "правила корреляции не сработали"},
            db=db,
            event_id=event.id,
        )
        if commit:
            db.commit()
        else:
            db.flush()
        return {
            "event_id": event.id,
            "correlated": False,
            "incident_id": None,
            "related_events": 0,
        }, False

    # 4. Привязка контекста и единая оценка по доказательствам исходного правила.
    incident = create_or_update_incident(db, related)
    if incident.rule_id is None:
        incident.rule_id = rule.id
        rule_for_factors = rule
        anchor_id = event.id
    else:
        rule_for_factors = db.get(CorrelationRule, incident.rule_id)
        anchor_id = (incident.severity_factors or {}).get("formation_anchor_event_id")

    audit(
        "correlated",
        {"rule": rule.name, "related_events": len(related)},
        db=db,
        incident_id=incident.id,
        event_id=event.id,
    )
    _recompute_formation_risk(db, incident, rule_for_factors, anchor_id)
    score, severity = incident.risk_score, incident.severity
    audit(
        "incident_created_or_updated",
        {"incident_id": incident.id, "risk_score": score, "severity": severity},
        db=db,
        incident_id=incident.id,
        event_id=event.id,
    )

    if commit:
        db.commit()
    else:
        db.flush()
    db.refresh(incident)

    # 5. Уведомление специалистов по ИБ о новом инциденте (§3.4)
    notify_analyst(db, incident, "incident_created")
    if commit:
        db.commit()
    else:
        db.flush()

    result = {
        "event_id": event.id,
        "correlated": True,
        "incident_id": incident.id,
        "related_events": len(related),
        "risk_score": score,
        "severity": severity,
        "rule": rule.name,
    }

    # 6. Инциденты из auto_analysis_levels передаются в LLM без задержек (§3.3.3, p:80) —
    # в фоне (stage-12): приём события не блокируется CPU-инференсом модели.
    # Признак возвращается явно (stage-19): вызавший ставит BackgroundTasks
    should_auto_analyze = bool(
        settings.auto_analysis and incident.severity in auto_analysis_levels()
    )
    return result, should_auto_analyze


def _recompute_formation_risk(
    db: Session,
    incident: Incident,
    rule_for_factors: CorrelationRule | None,
    anchor_id: int | None,
) -> None:
    if rule_for_factors is None:
        anchor, evidence = None, []
    else:
        anchor, evidence = formation_evidence(rule_for_factors, incident, anchor_id)
    if anchor is None:
        # Правило могли удалить или изменить. Не подменяем его правилом
        # нового события и не смешиваем старый score с новой критичностью.
        audit(
            "risk_assessment_retained",
            {
                "formation_rule_id": incident.rule_id,
                "reason": "formation_rule_missing" if rule_for_factors is None else "formation_evidence_missing",
            },
            db=db,
            incident_id=incident.id,
        )
        return

    risk_events = [
        {
            "raw_data": e.raw_data,
            "event_type": e.event_type,
            "asset_criticality": get_asset_criticality(db, e.asset_id),
        }
        for e in evidence
    ]
    # вероятность реализации угрозы — из данных события (§3.3.3, p:74);
    # числовая оценка остаётся для сортировки/отображения (считается один раз —
    # используется и в расчёте риска, и в severity_factors/аудите)
    threat_probability = p_implement(risk_events)
    score, _, risk_breakdown = calculate_risk_detail(
        risk_events,
        p_implement=threat_probability,
        correlation_confidence=correlation_confidence_for(anchor, evidence),
    )

    # Критичность по матрице MITRE (stage-17, процедура PDF v3.1,
    # docs/CRITICALITY_MATRIX.md): базовая — по тактике правила, повышение —
    # по условиям процедуры (критичный актив, маркеры, периметр, флаг
    # поставщика). Без тактики — числовая модель риска (fallback, §3.3.3)
    matrix_severity, escalation_reasons, escalation_detail = derive_severity_detail(
        rule_for_factors, evidence, incident.asset
    )
    if matrix_severity is not None:
        severity = matrix_severity
        severity_basis = "mitre_matrix"
    else:
        severity = score_to_severity(score)
        severity_basis = "risk_score"
    computed_severity = severity
    # A subsequent low alert may recompute the rule evidence, but it does
    # not silently erase an explicit True Positive floor.
    auto_decision = (incident.severity_factors or {}).get("auto_decision")
    if (isinstance(auto_decision, dict) and auto_decision.get("reason") == "llm_verdict_tp"
        and auto_decision.get("state") == "escalated" and severity == "low"):
        severity = "medium"
    incident.risk_score = score
    incident.severity = severity

    # Разбор оценки критичности для карточки инцидента (stage-22): из каких
    # факторов и с какими числами получился итоговый уровень. Полное
    # переприсвоение JSON-колонки (частичное изменение не отслеживается
    # SQLAlchemy — см. common.py); на обновлённых инцидентах разбор
    # пересчитывается по доказательствам исходного правила
    incident.severity_factors = {
        "basis": severity_basis,
        "severity": severity,
        "computed_severity": computed_severity,
        "computed_at": datetime.now(timezone.utc).isoformat(),
        **({"auto_decision": auto_decision} if auto_decision else {}),
        "formation_anchor_event_id": anchor.id,
        "evidence_count": len(evidence),
        # матрица MITRE (basis=mitre_matrix): базовый уровень по тактике +
        # сработавшие условия повышения с объяснениями (тактика — по правилу
        # формирования инцидента, стабильна при доклейке)
        "mitre": {
            "tactic": rule_for_factors.mitre_tactic,
            "technique": rule_for_factors.mitre_technique,
            "base_severity": MITRE_TACTIC_SEVERITY.get(rule_for_factors.mitre_tactic),
            "escalations": escalation_detail,
        } if matrix_severity is not None else None,
        # числовая модель риска (§3.3.3) — рассчитывается всегда (fallback и
        # числовая метрика «уровень риска» в карточке)
        "risk": risk_breakdown,
    }

    audit(
        "risk_calculated",
        {
            "risk_score": score,
            "severity": severity,
            "severity_basis": severity_basis,
            "mitre_tactic": rule_for_factors.mitre_tactic,
            "escalation_reasons": escalation_reasons,
            "p_implement": threat_probability,
        },
        db=db,
        incident_id=incident.id,
    )


def p_implement(risk_events: list[dict]) -> float:
    """Вероятность реализации угрозы (§3.3.3, p:74) из данных события.

    Явный rule.confidence в алерте (кастомные правила Wazuh) приоритетнее;
    иначе эвристика по уровню правила: level/15, зажатый в [0.05, 0.95]
    (уровень 3 → 0.2, уровень 10 → 0.67, уровень 15 → 0.95).
    """
    confidences = [
        (e.get("raw_data") or {}).get("rule", {}).get("confidence")
        for e in risk_events
    ]
    confidences = [float(c) for c in confidences if c is not None]
    if confidences:
        return max(0.05, min(0.95, max(confidences)))
    levels = [
        float((e.get("raw_data") or {}).get("rule", {}).get("level", 3) or 3)
        for e in risk_events
    ]
    return max(0.05, min(0.95, (max(levels, default=3.0)) / 15.0))


def get_asset_criticality(db: Session, asset_id: int | None) -> str | None:
    """Критичность защищаемого актива по id (None — актив не определён)."""
    if asset_id is None:
        return None
    asset = db.get(Asset, asset_id)
    return asset.criticality if asset else None
