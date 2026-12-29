"""Инциденты: список, карточка, статус, анализ, действия реагирования —
вынесено из app/api/routes.py (stage-19).

Оркестрация анализа (_run_incident_analysis) живёт в services/auto_analysis.py;
общие хелперы доступа/валидации — в app/api/common.py.
"""

from datetime import datetime, timezone

from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Query, Response
from sqlalchemy import String, case, cast, func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.api.common import (
    _ensure_incident_access,
    _not_executed,
    _validate_with_playbook,
    ensure_incident_open,
    get_incident_or_404,
)
from app.db import get_db
from app.models import AnalysisJob, Asset, Incident, ResponseAction, ResponsePlan, User
from app.schemas import (
    AnalysisJobOut, ExecuteActionIn, IncidentDetailOut, IncidentOut, IncidentPageOut, IncidentStatusIn,
    PrepareActionIn, ReportedCauseOut, ResponsePlanOut, VPNLifecycleConfirmationIn,
)
from app.services.audit import audit
from app.services.auth import get_current_user, require_admin
from app.services.analysis_jobs import enqueue, existing_request, job_info, latest_job, process_job
from app.services.execution import (
    LIVE_ATTEMPT_STATES, VPN_KEEP_MARKS, claim_response, dispatch_response, supports_response, undo_incident_real_actions,
)
from app.services.response_plans import (
    PlanUnavailable, analysis_version, displayable_plan, lock_incident, prepare_route, public_plan, response_scope,
)
from app.services.network_zones import resolve_source_zones
from app.services.llm_contract import incident_source_cause
from app.services.triage_artifacts import ensure_triage_route, final_view, prepare_triage_route
from app.services.vpn_control import VPN_ACTION, VPNControlError, VPNControlRejected, ensure_vpn_route, prepare_vpn_route
from app.services.vpn_lifecycle import VPNAttemptUnavailable, VPNLifecycleConflict, operate_vpn

router = APIRouter()

ALLOWED_INCIDENT_STATUSES = ("new", "in_progress", "closed")
ALLOWED_INCIDENT_SEVERITIES = ("low", "medium", "high", "critical")


def _parse_multiselect(raw: str | None, allowed: tuple[str, ...], name: str) -> list[str]:
    """Разбор query-параметра-мультивыбора «v1,v2» фильтров списка инцидентов (stage-15).

    Пустой/отсутствующий параметр → [] (без фильтра); недопустимое
    значение → 422 с перечнем допустимых.
    """
    if not raw or not raw.strip():
        return []
    values = [v.strip() for v in raw.split(",") if v.strip()]
    invalid = [v for v in values if v not in allowed]
    if invalid:
        raise HTTPException(
            status_code=422,
            detail=(
                f"Недопустимое значение параметра {name}: {', '.join(invalid)}. "
                f"Допустимые значения: {', '.join(allowed)}"
            ),
        )
    return list(dict.fromkeys(values))  # без дубликатов, с сохранением порядка


def _incident_feed_predicates(
    status: str | None, severity: str | None, search: str | None = None,
) -> list:
    statuses = _parse_multiselect(status, ALLOWED_INCIDENT_STATUSES, "status")
    severities = _parse_multiselect(severity, ALLOWED_INCIDENT_SEVERITIES, "severity")
    predicates = []
    if statuses:
        predicates.append(Incident.status.in_(statuses))
    if severities:
        predicates.append(Incident.severity.in_(severities))
    term = (search or "").strip()
    if term:
        def contains(column):
            # C collation may leave Cyrillic uppercase after LOWER; explicit
            # folding keeps Russian case-insensitive even on such databases.
            folded = func.translate(
                func.lower(column),
                "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ",
                "абвгдеёжзийклмнопрстуфхцчшщъыьэюя",
            )
            return folded.contains(term.lower(), autoescape=True)

        # Параметр передаётся связанной SQLAlchemy переменной. % и _
        # считаются буквальными символами, не шаблонами поиска.
        search_fields = [
            contains(Incident.title),
            contains(Incident.description),
            contains(Incident.attack_type),
            Incident.asset.has(contains(Asset.name)),
            Incident.analyst.has(contains(User.username)),
        ]
        number = term.removeprefix("#")
        if number.isascii() and number.isdecimal():
            search_fields.append(cast(Incident.id, String).contains(number, autoescape=True))
        predicates.append(or_(*search_fields))
    return predicates


def _incident_feed_items(
    db: Session, predicates: list, limit: int, offset: int, *, priority: bool = False,
) -> list[IncidentOut]:
    order = [Incident.created_at.desc(), Incident.id.desc()]
    if priority:
        rank = case({"critical": 4, "high": 3, "medium": 2, "low": 1},
                    value=Incident.severity, else_=0)
        order.insert(0, rank.desc())
    query = (
        select(Incident)
        .where(*predicates)
        .options(selectinload(Incident.asset), selectinload(Incident.analyst))
        .order_by(*order)
        .limit(limit)
        .offset(offset)
    )
    return [IncidentOut.model_validate(incident) for incident in db.scalars(query)]


@router.get("/incidents", response_model=list[IncidentOut])
def incidents(
    status: str | None = None,
    severity: str | None = None,
    limit: int = Query(100, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Совместимый ответ-массив, не более 100 записей.

    Продолжение доступно через offset. Новые клиенты для счётчиков и
    поиска используют /incidents/page.
    """
    return _incident_feed_items(db, _incident_feed_predicates(status, severity), limit, offset)


@router.get("/incidents/page", response_model=IncidentPageOut)
def incidents_page(
    status: str | None = None,
    severity: str | None = None,
    search: str | None = Query(None, max_length=200),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Ограниченная страница, число совпадений и глобальные счётчики."""
    predicates = _incident_feed_predicates(status, severity, search)
    total = db.scalar(select(func.count()).select_from(Incident).where(*predicates))
    summary = db.execute(
        select(
            func.count().label("total"),
            func.count().filter(Incident.severity == "critical").label("critical"),
            func.count().filter(Incident.severity == "high").label("high"),
            func.count().filter(Incident.status != "closed").label("active"),
        ).select_from(Incident)
    ).mappings().one()
    return {
        "items": _incident_feed_items(db, predicates, limit, offset, priority=True),
        "total": total,
        "limit": limit,
        "offset": offset,
        "summary": dict(summary),
    }


@router.get("/incidents/{incident_id}", response_model=IncidentDetailOut)
def incident_detail(
    incident_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Детальная карточка инцидента: события, история анализов, актив (§3.2)."""
    incident = get_incident_or_404(db, incident_id)
    detail = IncidentDetailOut.model_validate(incident)
    # справочник подсетей-источников (правка заказчика №3): distinct src_ip
    # событий → зона из network_zones; не найденные трактуются как внешние —
    # блок «Источники активности» в карточке
    detail.source_zones = resolve_source_zones(
        db, (event.src_ip for event in incident.events)
    )
    detail.analysis_version = analysis_version(db, incident_id)
    reported_cause = incident_source_cause(incident.events, incident.severity_factors)
    if reported_cause is not None:
        detail.source_reported_cause = ReportedCauseOut.model_validate(reported_cause)
    job = latest_job(db, incident_id)
    if job is not None:
        detail.analysis_job = AnalysisJobOut.model_validate(job_info(job))
    if incident.status != "closed":
        plans = db.scalars(
            select(ResponsePlan).where(
                ResponsePlan.incident_id == incident_id,
                ResponsePlan.analysis_version == detail.analysis_version,
                ResponsePlan.state == "prepared",
            ).order_by(ResponsePlan.id.desc())
        )
        detail.action_plans = [
            ResponsePlanOut.model_validate(public_plan(plan)) for plan in plans if displayable_plan(plan)
        ]
    return detail


@router.patch("/incidents/{incident_id}/status", response_model=IncidentOut)
def update_incident_status(
    incident_id: int,
    payload: IncidentStatusIn,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Смена статуса инцидента оператором (журналируется в аудит).

    Закрепляет инцидент за пользователем, если он свободен; чужой инцидент
    аналитику недоступен (stage-14). Закрытый инцидент допускает только
    возврат в работу (stage-16).
    """
    incident = lock_incident(db, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    _ensure_incident_access(incident, user, assign=True)
    if payload.status not in ALLOWED_INCIDENT_STATUSES:
        raise HTTPException(status_code=422, detail=f"Недопустимый статус: {payload.status}")
    # инцидент закрыт — операции запрещены, доступен только возврат в работу
    # (stage-16, фидбек); проверка после access-чека: reopen — только владелец
    # или админ, чужой аналитик на чужом закрытом инциденте получает 403
    if incident.status == "closed" and payload.status != "in_progress":
        raise HTTPException(
            status_code=409,
            detail="Инцидент закрыт — доступен только возврат в работу",
        )

    previous = incident.status
    incident.status = payload.status
    incident.updated_at = datetime.now(timezone.utc)
    # итоговый Summary оператора (фидбек заказчика 2026-11-18): сохраняется
    # при закрытии вместе со статусом (предзаполняется из последнего анализа
    # LLM в диалоге закрытия на фронтенде); None — не менять сохранённое
    summary_saved = False
    if payload.status == "closed" and payload.summary is not None:
        incident.summary = payload.summary
        summary_saved = True
    audit(
        "incident_status_changed",
        {
            "incident_id": incident.id,
            "from": previous,
            "to": payload.status,
            "summary_saved": summary_saved,
        },
        db=db,
        incident_id=incident.id,
    )
    db.commit()
    db.refresh(incident)
    return IncidentOut.model_validate(incident)


@router.post("/incidents/{incident_id}/analyze")
async def analyze(
    incident_id: int,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    idempotency_key: str | None = Header(default=None, max_length=128),
):
    """Persist an exact job before returning or starting any analysis."""
    incident = lock_incident(db, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    _ensure_incident_access(incident, user, assign=False)
    key = f"{user.id}:{idempotency_key}" if idempotency_key else None
    previous = existing_request(db, incident_id, "manual", key)
    if previous is None:
        ensure_incident_open(incident, "анализ недоступен")
        _ensure_incident_access(incident, user, assign=True)
        job = enqueue(db, incident, "manual", key)
        audit("incident_analysis_scheduled",
              {"job_id": job.id, "initiated_by": "manual", "by": user.username},
              db=db, incident_id=incident_id, user_id=user.id)
    else:
        job = previous
    info = job_info(job)
    job_id, state = job.id, job.state
    db.commit()
    if state == "queued":
        background_tasks.add_task(process_job, job_id)
    return {"incident_id": incident_id, "job_id": job_id, "job": info,
            "analysis": {"scheduled": state in {"queued", "running"}, "job_id": job_id, "state": state}}


@router.get("/incidents/{incident_id}/analysis-jobs/{job_id}", response_model=AnalysisJobOut)
def analysis_job_status(
    incident_id: int, job_id: int,
    db: Session = Depends(get_db), user: User = Depends(get_current_user),
):
    get_incident_or_404(db, incident_id)
    job = db.get(AnalysisJob, job_id)
    if job is None or job.incident_id != incident_id:
        raise HTTPException(status_code=404, detail="Задание анализа не найдено.")
    return job_info(job)



def _lock_open_response(db: Session, incident_id: int) -> Incident:
    incident = lock_incident(db, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    ensure_incident_open(incident, "действия реагирования недоступны")
    return incident


@router.post("/incidents/{incident_id}/prepare-action")
def prepare_action(
    incident_id: int,
    payload: PrepareActionIn,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Resolve and save a single preview. This endpoint never dispatches."""
    incident = _lock_open_response(db, incident_id)
    _ensure_incident_access(incident, user, assign=True)
    if analysis_version(db, incident_id) != payload.analysis_version:
        raise HTTPException(status_code=409, detail="Анализ обновился. Откройте свежую карточку.")

    action = payload.action
    playbook, validation = _validate_with_playbook(db, incident, action)
    pending = validation.get("requires_confirmation", False)
    plan, reason = None, None
    if not (validation["approved"] or pending):
        reason = validation["reason"]
    elif playbook is None or not supports_response(action):
        reason = "Для действия нет поддерживаемого сценария исполнения."
    else:
        try:
            scope = response_scope(incident, action)
            if action == VPN_ACTION:
                route = prepare_vpn_route(scope)
            elif action == "collect_evidence":
                route = prepare_triage_route(scope)
            else:
                route = prepare_route(scope)
        except VPNControlRejected:
            reason = "Не подтверждена привязка актива и сертификата у настроенного VPN-сервера."
        except VPNControlError:
            reason = "Не удалось связаться с контроллером VPN или подтвердить его ответ. Команда не отправлена."
        except PlanUnavailable as exc:
            reason = str(exc)
        else:
            previous = db.scalars(
                select(ResponsePlan).where(
                    ResponsePlan.incident_id == incident_id,
                    ResponsePlan.analysis_version == payload.analysis_version,
                    ResponsePlan.action == action, ResponsePlan.state == "prepared",
                ).order_by(ResponsePlan.id.desc())
            ).all()
            for old in previous:
                if (
                    plan is None and old.route == route and old.playbook_id == playbook.id
                    and old.requires_confirmation == pending
                ):
                    plan = old
                else:
                    old.state = "superseded"
            if plan is None:
                plan = ResponsePlan(
                    incident_id=incident_id, analysis_version=payload.analysis_version,
                    action=action, route=route, requires_confirmation=pending,
                    playbook_id=playbook.id, requested_by=user.username,
                )
                db.add(plan)
                db.flush()
    if plan is not None:
        preview = public_plan(plan)
        execution = _not_executed("pending_confirmation" if pending else "manual_run",
                                  action, validation["reason"], playbook)
        event = "response_plan_prepared"
        details = {**preview, "by": user.username}
    else:
        preview = None
        execution = {**_not_executed("blocked", action, reason, playbook),
                     "state": "not_started", "result": reason}
        event = "response_plan_not_prepared"
        details = {"action": action, "reason": reason, "by": user.username}
    audit(event, details, db=db, incident_id=incident_id, user_id=user.id)
    db.commit()
    return {"incident_id": incident_id, "action": action, "plan": preview,
            "validation": validation, "execution": execution}


def _submit_action(
    db: Session, incident_id: int, payload: ExecuteActionIn, user: User,
    *, admin_confirmation: bool,
) -> dict:
    incident = _lock_open_response(db, incident_id)
    _ensure_incident_access(incident, user, assign=True)
    plan = db.get(ResponsePlan, payload.plan_id, populate_existing=True)
    if (
        plan is None or plan.incident_id != incident_id
        or plan.analysis_version != payload.analysis_version or plan.action != payload.action
    ):
        raise HTTPException(status_code=409, detail="План не соответствует выбранному действию.")
    if plan.state != "prepared":
        raise HTTPException(status_code=409, detail="План уже использован или заменён.")
    if not supports_response(plan.action) or not displayable_plan(plan):
        raise HTTPException(status_code=409, detail="Этот маршрут больше не поддерживается. Подготовьте новый план.")
    if analysis_version(db, incident_id) != plan.analysis_version:
        raise HTTPException(status_code=409, detail="Анализ обновился. Подготовьте новый план.")
    if plan.requires_confirmation != admin_confirmation:
        raise HTTPException(status_code=409, detail="Используйте предусмотренный для этого плана маршрут.")
    playbook, validation = _validate_with_playbook(db, incident, plan.action)
    if bool(validation.get("requires_confirmation")) != plan.requires_confirmation:
        raise HTTPException(status_code=409, detail="Требования к подтверждению изменились.")
    if admin_confirmation:
        playbook, validation = _validate_with_playbook(db, incident, plan.action, admin_confirmed=True)
    if not validation["approved"] or playbook is None or playbook.id != plan.playbook_id:
        raise HTTPException(status_code=409, detail="Политика или сценарий изменились. Подготовьте новый план.")
    try:
        # Comparison only: the command will use the saved route, never this
        # newly read scope or another agent found under the old name.
        current_scope = response_scope(incident, plan.action)
    except PlanUnavailable:
        current_scope = None
    if current_scope != plan.route["scope"]:
        raise HTTPException(status_code=409, detail="События или цель изменились. Подготовьте новый план.")

    action, by = plan.action, user.username
    if action == VPN_ACTION:
        if not admin_confirmation:
            raise HTTPException(status_code=409, detail="Для блокировки VPN нужно подтверждение администратора.")
        try:
            ensure_vpn_route(plan.route)
        except VPNControlError:
            raise HTTPException(status_code=409, detail="Привязка VPN изменилась или недоступна. Подготовьте новый план.") from None
    if action == "collect_evidence":
        try:
            ensure_triage_route(plan.route)
        except PlanUnavailable as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
    playbook_fields = {
        "playbook": playbook.name, "playbook_description": playbook.description,
        "playbook_steps": playbook.steps,
    }
    attempt = claim_response(db, incident, plan, by, admin_confirmed=admin_confirmation)
    if attempt is None:
        raise HTTPException(status_code=409,
                            detail="Для этой цели уже зарегистрирована попытка. Повтора нет.")
    attempt_id, metadata = attempt
    execution = dispatch_response(db, incident_id, action, attempt_id, metadata, validation,
                                  playbook_fields, confirmed_by=by if admin_confirmation else None)
    if admin_confirmation:
        execution["confirmed_by"] = by
    result = {"action": action, "validation": validation, "execution": execution}
    return {"incident_id": incident_id, **result, "results": [result]}


@router.post("/incidents/{incident_id}/confirm-action")
def confirm_action(
    incident_id: int,
    payload: ExecuteActionIn,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    """Confirm precisely one prepared plan; never infer action from the latest analysis."""
    return _submit_action(db, incident_id, payload, admin, admin_confirmation=True)


@router.post("/incidents/{incident_id}/execute-action")
def execute_action(
    incident_id: int,
    payload: ExecuteActionIn,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Submit one prepared plan that does not require the administrator route."""
    return _submit_action(db, incident_id, payload, user, admin_confirmation=False)


@router.post("/incidents/{incident_id}/vpn/{attempt_id}/status")
def vpn_response_status(
    incident_id: int, attempt_id: int, response: Response,
    db: Session = Depends(get_db), admin: User = Depends(require_admin),
):
    return _operate_vpn_response(db, admin, response, incident_id, attempt_id, "status")


@router.post("/incidents/{incident_id}/vpn/{attempt_id}/{operation}")
def confirm_vpn_response_operation(
    incident_id: int, attempt_id: int, operation: Literal["continue", "restore"],
    payload: VPNLifecycleConfirmationIn, response: Response,
    db: Session = Depends(get_db), admin: User = Depends(require_admin),
):
    return _operate_vpn_response(db, admin, response, incident_id, attempt_id, operation, payload.observation_id)


def _operate_vpn_response(db: Session, admin: User, response: Response, incident_id: int, attempt_id: int,
                          operation: str, observation_id: str | None = None) -> dict:
    def validate_continue(incident: Incident, record: ResponseAction) -> None:
        ensure_incident_open(incident, "продолжение отключения VPN недоступно")
        playbook, validation = _validate_with_playbook(db, incident, VPN_ACTION, admin_confirmed=True)
        if not validation["approved"] or playbook is None or playbook.id != record.playbook_id:
            raise VPNLifecycleConflict("Политика отключения VPN или сценарий изменились.")
        try:
            current_scope = response_scope(incident, VPN_ACTION)
        except PlanUnavailable as exc:
            raise VPNLifecycleConflict("События больше не подтверждают выбранную VPN-цель.") from exc
        original_scope = record.metadata_json["route"]["scope"]
        if any(current_scope[key] != original_scope[key] for key in ("asset_id", "asset_name", "target")):
            raise VPNLifecycleConflict("События или защищаемый актив указывают на другую VPN-цель.")

    try:
        result = operate_vpn(db, incident_id, attempt_id, admin, operation,
                             observation_id=observation_id, validate_continue=validate_continue)
    except VPNAttemptUnavailable:
        raise HTTPException(status_code=404, detail="Активная VPN-попытка не найдена.") from None
    except VPNLifecycleConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    response.headers["Cache-Control"] = "no-store"
    return result


@router.get("/incidents/{incident_id}/triage/{attempt_id}")
def triage_result(
    incident_id: int, attempt_id: int, response: Response,
    db: Session = Depends(get_db), user: User = Depends(get_current_user),
):
    """Read only this analyst's recorded attempt, on the pinned protected asset."""
    incident = lock_incident(db, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Инцидент не найден.")
    _ensure_incident_access(incident, user, assign=False)
    record = db.get(ResponseAction, attempt_id, populate_existing=True)
    result = final_view(db, incident, record, user.id) if record is not None else None
    if result is None:
        raise HTTPException(status_code=404, detail="Отчёт ограниченного Трианжа не найден.")
    response.headers["Cache-Control"] = "no-store"
    db.commit()
    return result


@router.post("/incidents/{incident_id}/reset-actions")
def reset_actions(
    incident_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Reset UI marks without claiming rollback based on a manager receipt."""
    incident = _lock_open_response(db, incident_id)
    _ensure_incident_access(incident, user, assign=False)
    by, user_id = user.username, user.id
    undo_results = undo_incident_real_actions(db, incident, requested_by=by)
    incident = _lock_open_response(db, incident_id)
    _ensure_incident_access(incident, user, assign=False)
    marks = {
        action: mark for action, mark in (incident.manual_actions or {}).items()
        if isinstance(mark, dict) and mark.get("state") in (LIVE_ATTEMPT_STATES | VPN_KEEP_MARKS)
    }
    incident.manual_actions = marks
    audit("incident_actions_reset", {"by": by, "undo": undo_results},
          db=db, incident_id=incident_id, user_id=user_id)
    db.commit()
    return {"incident_id": incident_id, "reset": True, "manual_actions": marks, "undo": undo_results}
