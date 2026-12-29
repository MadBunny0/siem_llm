"""Submit only frozen response plans and record attempts before transport."""

from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from uuid import uuid4

from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from app.models import Analysis, Incident, ResponseAction, ResponsePlan
from app.services.audit import audit
from app.services.response_plans import PlanUnavailable, lock_incident, plan_fingerprint
from app.services.triage_artifacts import COMMAND as TRIAGE_COMMAND, PROFILE as TRIAGE_PROFILE, ensure_triage_route
from app.services.validation import is_retired_action
from app.services.vpn_control import VPN_ACTION, VPNControlError, VPNControlRejected, valid_vpn_route, vpn_effect
from app.services.wazuh_api import WazuhAPIError, WazuhClient, manager_accepted, manager_identity

# Fixed existing response interfaces and the restricted manual Linux profile.
WAZUH_AR_COMMANDS: dict[str, tuple[str, str, str | None]] = {
    "block_ip": ("!block-ip.sh", "add", "delete"),
    "isolate_host": ("!isolate-host.sh", "add", "delete"),
    # правка заказчика (2026-11-29): физические эффекты для «пассивных»
    # playbook — файл мониторинга и бандл доказательств на ВМ актива
    "monitor": ("!monitor-incident.sh", "start", "stop"),
    "collect_evidence": (TRIAGE_COMMAND, "collect", None),
}

NOT_STARTED = "not_started"
DISPATCHING = "dispatching"
MANAGER_ACCEPTED = "manager_accepted"
DELIVERY_UNKNOWN = "delivery_unknown"
LIVE_ATTEMPT_STATES = {DISPATCHING, MANAGER_ACCEPTED, DELIVERY_UNKNOWN}
LEGACY_UNVERIFIED = "legacy_unverified"
VPN_REVOKE_UNKNOWN = "vpn_revoke_unknown"
VPN_BLOCKED_SESSION_UNVERIFIED = "vpn_blocked_session_unverified"
VPN_SESSION_DISCONNECTED = "vpn_session_disconnected"
VPN_BLOCKED_NO_SESSION = "vpn_blocked_no_session"
VPN_VERIFIED_OUTCOMES = {VPN_SESSION_DISCONNECTED, VPN_BLOCKED_NO_SESSION}
VPN_RESTORE_UNVERIFIED = "vpn_restore_unverified"
VPN_ACCESS_RESTORED = "vpn_access_restored"
VPN_KEEP_MARKS = VPN_VERIFIED_OUTCOMES | {VPN_REVOKE_UNKNOWN, VPN_BLOCKED_SESSION_UNVERIFIED, VPN_RESTORE_UNVERIFIED}
VPN_LIFECYCLE_STATES = VPN_KEEP_MARKS | {DISPATCHING}


def supports_response(action: str) -> bool:
    return not is_retired_action(action) and (action == VPN_ACTION or action in WAZUH_AR_COMMANDS)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ar_arguments(action: str, verb: str, target: str) -> list[str]:
    return [verb] if action == "isolate_host" else [verb, target]


def _mark(incident: Incident, record_id: int, action: str, metadata: dict) -> None:
    public_triage = {}
    job = metadata.get("triage")
    if isinstance(job, dict) and job.get("profile") == TRIAGE_PROFILE:
        report = job.get("report") or {}
        public_triage = {
            "triage_profile": TRIAGE_PROFILE,
            "triage_state": report.get("state", "failed" if metadata["state"] == NOT_STARTED else "awaiting"),
        }
    public_vpn = {}
    vpn = metadata.get("vpn")
    if action == VPN_ACTION and isinstance(vpn, dict):
        public_vpn = {"vpn_revocation": vpn.get("revocation"), "vpn_session": vpn.get("session"),
                      "vpn_restore": (vpn.get("restore") or {}).get("state")}
    incident.manual_actions = {
        **(incident.manual_actions or {}),
        action: {
            "mode": "real",
            "state": metadata["state"],
            "result": metadata.get("delivery_detail"),
            "at": metadata["started_at"],
            "by": metadata.get("requested_by"),
            "target": metadata["target"],
            "agent_id": (metadata.get("wazuh") or {}).get("agent_id"),
            "attempt_id": record_id,
            "rollback_state": (metadata.get("rollback") or {}).get("state"),
            **public_triage,
            **public_vpn,
        },
    }


def _vpn_lock_key(route: dict) -> int:
    authority, fingerprint, _ = plan_fingerprint(route)
    guard = sha256(f"siem:vpn:{authority}:{fingerprint}".encode()).digest()[:8]
    return int.from_bytes(guard, "big", signed=True)


def _try_vpn_lock(connection, route: dict) -> bool:
    return connection.scalar(text("SELECT pg_try_advisory_xact_lock(:guard)"), {"guard": _vpn_lock_key(route)})


@contextmanager
def vpn_operation_guard(db: Session, route: dict):
    # A separate transaction keeps this lock across the durable stage commits.
    with db.get_bind().begin() as connection:
        yield _try_vpn_lock(connection, route)


def _live_attempt(db: Session, incident_id: int, plan: ResponsePlan) -> bool:
    requested_route = plan_fingerprint(plan.route)
    if plan.action == VPN_ACTION:
        _, fingerprint, _ = requested_route
        # A busy operation may be committing to the currently locked incident.
        # Try the shared certificate lock without waiting for that commit.
        if not _try_vpn_lock(db, plan.route):
            return True
        identity = ResponseAction.metadata_json["route"]["vpn"]
        previous = db.scalar(select(ResponseAction.id).where(
            ResponseAction.action_type == VPN_ACTION,
            identity["server"].as_string() == plan.route["vpn"]["server"],
            identity["binding"]["fingerprint"].as_string() == fingerprint,
            ResponseAction.metadata_json["state"].as_string().in_(VPN_LIFECYCLE_STATES),
        ).limit(1))
        return previous is not None
    for record in db.scalars(
        select(ResponseAction).where(
            ResponseAction.incident_id == incident_id,
            ResponseAction.action_type == plan.action,
        )
    ):
        metadata = record.metadata_json or {}
        if metadata.get("mode") != "real" or metadata.get("undone_at"):
            continue
        if metadata.get("state", LEGACY_UNVERIFIED) not in LIVE_ATTEMPT_STATES | {LEGACY_UNVERIFIED}:
            continue
        route = metadata.get("route")
        if route:
            if plan_fingerprint(route) == requested_route:
                return True
        # Older records do not pin the manager. Do not retry the same effect
        # while an unknown historical result for that target is still open.
        elif metadata.get("target") in (None, requested_route[2]):
            return True
    return False


def claim_response(
    db: Session, incident: Incident, plan: ResponsePlan, requested_by: str, *, admin_confirmed: bool = False,
) -> tuple[int, dict] | None:
    """Claim the one plan under the incident lock and durably log the attempt."""
    if not supports_response(plan.action):
        return None
    if plan.action == VPN_ACTION and not (admin_confirmed and plan.requires_confirmation and valid_vpn_route(plan.route)):
        return None
    if _live_attempt(db, incident.id, plan):
        return None
    triage_id = None
    if plan.action == "collect_evidence":
        try:
            ensure_triage_route(plan.route)
        except PlanUnavailable:
            return None
        triage_id = uuid4().hex
    claimed = db.execute(
        update(ResponsePlan).where(ResponsePlan.id == plan.id, ResponsePlan.state == "prepared")
        .values(state="claimed").execution_options(synchronize_session=False)
    )
    if claimed.rowcount != 1:
        return None

    action, route = plan.action, plan.route
    target = route["scope"]["target"]
    metadata = {
        "mode": "real", "state": DISPATCHING, "target": target,
        "started_at": _now(), "requested_by": requested_by,
        "plan_id": plan.id, "analysis_version": plan.analysis_version,
        "route": route,
    }
    if action == VPN_ACTION:
        identity = route["vpn"]
        metadata["vpn"] = {"operation_id": uuid4().hex, "revocation": "pending", "session": "not_requested"}
        routed_to = {"vpn_server": identity["server"], "certificate_serial": identity["binding"]["serial"],
                     "certificate_fingerprint": identity["binding"]["fingerprint"]}
    else:
        command, verb, undo_verb = WAZUH_AR_COMMANDS[action]
        recipient = route["recipient"]
        routed_to = {"agent_id": recipient["id"]}
        metadata["wazuh"] = {
            "agent_id": recipient["id"], "agent_name": recipient["name"],
            "command": command, "arguments": _ar_arguments(action, verb, target),
        }
        if triage_id is not None:
            metadata["triage"] = {"profile": TRIAGE_PROFILE, "request_id": triage_id}
            metadata["wazuh"]["arguments"] = [verb, str(incident.id), triage_id, recipient["id"]]
        if undo_verb is not None:
            metadata["undo_arguments"] = _ar_arguments(action, undo_verb, target)
    record = ResponseAction(
        incident_id=incident.id, playbook_id=plan.playbook_id,
        action_type=action, result="Попытка зарегистрирована, доставка ещё не подтверждена.",
        initiated_by=f"manual:{requested_by}", metadata_json=metadata,
    )
    db.add(record)
    db.flush()
    record_id = record.id
    _mark(incident, record_id, action, metadata)
    audit(
        "response_dispatch_recorded",
        {"attempt_id": record_id, "plan_id": plan.id, "action": action,
         "analysis_version": plan.analysis_version, "target": target,
         "asset_id": route["scope"]["asset_id"], **routed_to, "by": requested_by},
        db=db, incident_id=incident.id,
    )
    db.commit()  # No command may be sent before this commit succeeds.
    return record_id, metadata


def _send_saved(route: dict, command: str, arguments: list[str], rollback: bool = False,
                *, linux_platform: str | None = None) -> dict:
    """Submit at most once to the recorded recipient; a receipt is not an effect."""
    verb = "отката" if rollback else "реагирования"
    recipient = route["recipient"]
    if route["manager"] != manager_identity():
        return {"state": NOT_STARTED, "reason": "manager_changed",
                "detail": "Менеджер изменился. Команда не отправлена."}
    attempted = False
    try:
        with WazuhClient() as client:
            match = (client.matches_agent(recipient, linux_platform=linux_platform) if linux_platform is not None
                     else client.matches_agent(recipient))
            if not match:
                return {"state": NOT_STARTED, "reason": "recipient_changed",
                        "detail": "Сохранённый адресат не подтверждён. Команда не отправлена."}
            attempted = True
            response = client.active_response(recipient["id"], command, arguments)
    except WazuhAPIError:
        if not attempted:
            return {"state": NOT_STARTED, "reason": "recipient_unverified",
                    "detail": "Не удалось проверить сохранённого адресата. Команда не отправлена."}
        return {"state": DELIVERY_UNKNOWN, "reason": "no_manager_receipt",
                "detail": f"Приём команды {verb} не подтверждён. Автоповтора нет."}
    if not manager_accepted(response, recipient["id"]):
        return {"state": DELIVERY_UNKNOWN, "reason": "no_manager_receipt",
                "detail": f"Нет точной квитанции о приёме команды {verb} этим агентом."}
    return {"state": MANAGER_ACCEPTED,
            "detail": f"Менеджер принял команду {verb}. Эффект на агенте не подтверждён."}


def _record_analysis_result(
    db: Session, version: int, action: str, validation: dict, result: dict, confirmed_by: str | None,
) -> None:
    if not version:
        return
    analysis = db.get(Analysis, version)
    raw = dict(analysis.response_raw or {}) if analysis else {}
    rows = raw.get("results")
    if not isinstance(rows, list) or not any(isinstance(x, dict) and x.get("action") == action for x in rows):
        return
    stored = {**result, "confirmed_by": confirmed_by} if confirmed_by else result
    raw["results"] = [
        {**row, "validation": validation, "execution": stored}
        if isinstance(row, dict) and row.get("action") == action else row
        for row in rows
    ]
    first = raw["results"][0]
    if isinstance(first, dict) and first.get("action") == action:
        raw["validation"], raw["execution"] = validation, stored
    analysis.response_raw = raw


def _vpn_stage(db: Session, incident_id: int, record_id: int, *, event: str,
               expected: str, expected_session: str, changes: dict, state: str, detail: str) -> dict | None:
    incident = lock_incident(db, incident_id)
    record = db.get(ResponseAction, record_id, populate_existing=True)
    if not (incident and record and record.incident_id == incident_id and record.action_type == VPN_ACTION):
        return None
    saved = record.metadata_json or {}
    job = saved.get("vpn")
    if not (
        valid_vpn_route(saved.get("route")) and isinstance(job, dict)
        and job.get("revocation") == expected and job.get("session") == expected_session
        and isinstance(operation_id := job.get("operation_id"), str) and len(operation_id) == 32
        and all(char in "0123456789abcdef" for char in operation_id)
    ):
        return None
    scope = saved["route"]["scope"]
    identity = saved["route"]["vpn"]
    record.metadata_json = {
        **saved, "vpn": {**job, **changes}, "state": state, "delivery_detail": detail,
    }
    record.result = detail
    marker = (incident.manual_actions or {}).get(VPN_ACTION) or {}
    if marker.get("attempt_id") == record_id:
        _mark(incident, record_id, VPN_ACTION, record.metadata_json)
    audit(event, {"attempt_id": record_id, "action": VPN_ACTION, "operation_id": operation_id,
                  "by": job.get("stage_operator", saved.get("requested_by")),
                  "original_requester": saved.get("requested_by"),
                  "asset_id": scope["asset_id"], "target": scope["target"],
                  "server": identity["server"], "certificate_serial": identity["binding"]["serial"],
                  "certificate_fingerprint": identity["binding"]["fingerprint"], **changes},
          db=db, incident_id=incident_id)
    committed = record.metadata_json
    db.commit()  # A durable stage, never just a transient transport response.
    return committed


def dispatch_vpn_stages(db: Session, incident_id: int, record_id: int) -> dict | None:
    saved = _vpn_stage(db, incident_id, record_id, event="vpn_revocation_requested", expected="pending", expected_session="not_requested",
                       changes={"revocation": "requested"}, state=DISPATCHING,
                       detail="Запрошена серверная блокировка VPN-сертификата.")
    if saved is None:
        return None
    route, operation_id = saved["route"], saved["vpn"]["operation_id"]
    try:
        revoke = vpn_effect("revoke", route, operation_id)
    except VPNControlRejected:
        revoke = "not_revoked"
    except VPNControlError:
        revoke = "revoke_unknown"
    if revoke != "revoked":
        no_effect = revoke == "not_revoked"
        outcome = {"state": NOT_STARTED if no_effect else VPN_REVOKE_UNKNOWN,
                   "reason": "vpn_revocation_rejected" if no_effect else "vpn_revocation_unverified",
                   "detail": "Сервер отклонил блокировку. Разрыв не запускался." if no_effect else
                             "Блокировка сертификата не подтверждена. Разрыв не запускался."}
        _vpn_stage(db, incident_id, record_id, event="vpn_revocation_outcome", expected="requested", expected_session="not_requested",
                   changes={"revocation": "rejected" if no_effect else "unverified", "session": "not_requested"},
                   state=outcome["state"], detail=outcome["detail"])
        return outcome

    blocked = _vpn_stage(db, incident_id, record_id, event="vpn_revocation_verified", expected="requested", expected_session="not_requested",
                         changes={"revocation": "verified", "session": "not_requested"},
                         state=VPN_BLOCKED_SESSION_UNVERIFIED,
                         detail="На VPN-сервере подтверждён запрет сертификата. Сессия ещё не проверена.")
    if blocked is None:
        return None
    return disconnect_vpn(db, incident_id, record_id)


def disconnect_vpn(db: Session, incident_id: int, record_id: int) -> dict | None:
    dispatched = _vpn_stage(db, incident_id, record_id, event="vpn_disconnect_requested", expected="verified", expected_session="not_requested",
                            changes={"session": "requested"}, state=VPN_BLOCKED_SESSION_UNVERIFIED,
                            detail="Сертификат заблокирован. Запрошен разрыв только этой сессии.")
    if dispatched is None:
        return None
    route, operation_id = dispatched["route"], dispatched["vpn"]["operation_id"]
    try:
        session = vpn_effect("disconnect", route, operation_id)
    except VPNControlError:
        session = "session_unknown"
    if session == "disconnected":
        state, detail = VPN_SESSION_DISCONNECTED, "Запрет сертификата и разрыв конкретной VPN-сессии подтверждены."
    elif session == "no_session":
        state, detail = VPN_BLOCKED_NO_SESSION, "Сертификат заблокирован. Активной сессии уже не было."
    else:
        state, detail = VPN_BLOCKED_SESSION_UNVERIFIED, "Сертификат заблокирован, разрыв сессии не подтверждён."
    _vpn_stage(db, incident_id, record_id, event="vpn_disconnect_outcome", expected="verified", expected_session="requested",
               changes={"session": session}, state=state, detail=detail)
    return {"state": state, "detail": detail, **({"reason": "vpn_disconnect_unverified"}
                                                 if state == VPN_BLOCKED_SESSION_UNVERIFIED else {})}


def dispatch_response(
    db: Session, incident_id: int, action: str, record_id: int, metadata: dict,
    validation: dict, playbook_fields: dict, confirmed_by: str | None = None,
) -> dict:
    if action == VPN_ACTION and valid_vpn_route(metadata.get("route")):
        with vpn_operation_guard(db, metadata["route"]) as acquired:
            if not acquired:
                return {**playbook_fields, "executed": False, "action": action, "mode": "real",
                        "state": DISPATCHING, "reason": "vpn_operation_busy", "attempt_id": record_id,
                        "result": "Другая проверка уже работает с этим сертификатом. Проверьте состояние VPN."}
            return _dispatch_response(db, incident_id, action, record_id, metadata, validation, playbook_fields, confirmed_by)
    return _dispatch_response(db, incident_id, action, record_id, metadata, validation, playbook_fields, confirmed_by)


def _dispatch_response(
    db: Session, incident_id: int, action: str, record_id: int, metadata: dict,
    validation: dict, playbook_fields: dict, confirmed_by: str | None,
) -> dict:
    transport = metadata.get("wazuh") or {}
    if not supports_response(action):
        outcome = {"state": NOT_STARTED, "reason": "response_retired",
                   "detail": "Этот способ реагирования больше не поддерживается. Команда не отправлена."}
    elif action == VPN_ACTION:
        if not (confirmed_by and confirmed_by == metadata.get("requested_by") and valid_vpn_route(metadata.get("route"))):
            return {**playbook_fields, "executed": False, "action": action, "mode": "real",
                    "state": NOT_STARTED, "reason": "vpn_route_unverified", "attempt_id": record_id,
                    "result": "Маршрут или подтверждение VPN не проверены. Команда не отправлена."}
        outcome = dispatch_vpn_stages(db, incident_id, record_id)
        if outcome is None:
            return {**playbook_fields, "executed": False, "action": action, "mode": "real",
                    "state": DISPATCHING, "reason": "vpn_attempt_already_claimed", "attempt_id": record_id,
                    "result": "Попытка уже обработана либо не соответствует записи. Повтора нет."}
    elif action == "collect_evidence":
        # Fail closed even for historical prepared attempts. Never dispatch the
        # previous broad collector or construct a command/path from a report.
        triage = metadata.get("triage") or {}
        request_id = triage.get("request_id")
        try:
            ensure_triage_route(metadata["route"])
            if (triage.get("profile") != TRIAGE_PROFILE or transport["command"] != TRIAGE_COMMAND
                    or not isinstance(request_id, str) or len(request_id) != 32
                    or any(char not in "0123456789abcdef" for char in request_id)
                    or transport["arguments"] != ["collect", str(incident_id), request_id,
                                                  metadata["route"]["recipient"]["id"]]):
                raise PlanUnavailable("Маршрут Трианжа не подтверждён.")
        except PlanUnavailable:
            outcome = {"state": NOT_STARTED, "reason": "triage_route_unverified",
                       "detail": "Ограниченный маршрут Трианжа не подтверждён. Сбор не отправлен."}
        else:
            outcome = _send_saved(metadata["route"], TRIAGE_COMMAND, transport["arguments"],
                                  linux_platform=metadata["route"]["recipient"]["platform"])
    else:
        command, verb, _ = WAZUH_AR_COMMANDS[action]
        if transport.get("command") != command or transport.get("arguments") != _ar_arguments(action, verb, metadata["target"]):
            outcome = {"state": NOT_STARTED, "reason": "response_transport_changed",
                       "detail": "Сохранённая команда не входит в актуальный сценарий. Команда не отправлена."}
        else:
            outcome = _send_saved(metadata["route"], command, transport["arguments"])
    result = {
        **playbook_fields, "executed": outcome["state"] in VPN_VERIFIED_OUTCOMES, "mode": "real", "state": outcome["state"],
        "action": action, "target": metadata["target"], "attempt_id": record_id,
        "result": outcome["detail"],
    }
    if outcome.get("reason"):
        result["reason"] = outcome["reason"]
    incident = lock_incident(db, incident_id)
    record = db.get(ResponseAction, record_id, populate_existing=True)
    # The delivery write cannot erase a terminal report reconciled by a
    # concurrent reader after the attempt was durably recorded.
    saved = record.metadata_json or metadata
    metadata = {**saved, "state": outcome["state"], "delivery_detail": outcome["detail"],
                "delivery_checked_at": _now()}
    job = metadata.get("triage")
    if isinstance(job, dict) and job.get("profile") == TRIAGE_PROFILE:
        report = job.get("report") or {}
        result["triage_profile"] = TRIAGE_PROFILE
        result["triage_state"] = report.get("state", "failed" if outcome["state"] == NOT_STARTED else "awaiting")
    if action == VPN_ACTION:
        result.update(vpn_revocation=metadata["vpn"]["revocation"], vpn_session=metadata["vpn"]["session"])
    record.metadata_json = metadata
    record.result = result["result"]
    marker = (incident.manual_actions or {}).get(action) or {}
    if marker.get("attempt_id") == record_id:
        _mark(incident, record_id, action, metadata)
    _record_analysis_result(db, metadata["analysis_version"], action, validation, result, confirmed_by)
    audit("response_dispatch_outcome",
          {"attempt_id": record_id, "action": action, **outcome, "by": metadata.get("requested_by")},
          db=db, incident_id=incident_id)
    db.commit()
    return result


def _undo_outcome(action: str, state: str, detail: str, reason: str | None = None) -> dict:
    return {"action": action, "executed": False, "state": state, "detail": detail,
            **({"reason": reason} if reason else {})}


def _undo_saved(db: Session, incident_id: int, record_id: int, requested_by: str | None) -> dict:
    incident = lock_incident(db, incident_id)
    record = db.get(ResponseAction, record_id, populate_existing=True)
    action, metadata = record.action_type, dict(record.metadata_json or {})
    mapping = WAZUH_AR_COMMANDS.get(action)
    if mapping is None or mapping[2] is None:
        detail = ("Для снятия VPN-запрета используйте отдельное подтверждение восстановления доступа."
                  if action == VPN_ACTION else "Для этой записи откат не предусмотрен.")
        return _undo_outcome(action, NOT_STARTED, detail, "rollback_not_supported")

    rollback = metadata.get("rollback") or {}
    if rollback.get("state") in LIVE_ATTEMPT_STATES:
        return _undo_outcome(action, rollback["state"],
                             rollback.get("detail") or "Попытка отката уже зарегистрирована.")
    if metadata.get("state") != MANAGER_ACCEPTED:
        return _undo_outcome(action, NOT_STARTED,
                             "Приём исходной команды не подтверждён. Откат не отправлен.",
                             "original_delivery_unverified")

    route, transport = metadata.get("route"), metadata.get("wazuh") or {}
    command, _verb, undo_verb = mapping
    target, arguments = metadata.get("target"), metadata.get("undo_arguments")
    if not (
        route and target and route["scope"]["target"] == target
        and route["recipient"]["id"] == transport.get("agent_id")
        and command == transport.get("command")
        and arguments == _ar_arguments(action, undo_verb, target)
    ):
        return _undo_outcome(action, NOT_STARTED,
                             "Нет сохранённого точного адресата и параметров. Откат не отправлен.",
                             "missing_saved_rollback")

    record.metadata_json = {
        **metadata,
        "rollback": {"state": DISPATCHING, "started_at": _now(), "by": requested_by},
    }
    audit("response_rollback_recorded",
          {"attempt_id": record_id, "action": action, "target": target,
           "agent_id": route["recipient"]["id"], "by": requested_by}, db=db, incident_id=incident_id)
    db.commit()  # Persist the claim before a possible external effect.

    outcome = _send_saved(route, command, arguments, rollback=True)
    incident = lock_incident(db, incident_id)
    record = db.get(ResponseAction, record_id, populate_existing=True)
    metadata = dict(record.metadata_json)
    metadata["rollback"] = {**metadata["rollback"], **outcome, "delivery_checked_at": _now()}
    # A manager receipt does not prove rollback; never populate undone_at/by here.
    record.metadata_json = metadata
    marker = (incident.manual_actions or {}).get(action) or {}
    if marker.get("attempt_id") == record_id:
        _mark(incident, record_id, action, metadata)
    audit("response_rollback_outcome",
          {"attempt_id": record_id, "action": action, **outcome, "by": requested_by},
          db=db, incident_id=incident_id)
    db.commit()
    return _undo_outcome(action, outcome["state"], outcome["detail"], outcome.get("reason"))


def undo_incident_real_actions(db: Session, incident: Incident, requested_by: str | None = None) -> list[dict]:
    incident_id = incident.id
    records = db.scalars(
        select(ResponseAction).where(
            ResponseAction.incident_id == incident_id,
            ResponseAction.metadata_json["mode"].as_string() == "real",
            ResponseAction.metadata_json["undone_at"].as_string().is_(None),
        ).order_by(ResponseAction.id)
    )
    record_ids = [record.id for record in records
                  if (record.metadata_json or {}).get("state") not in {NOT_STARTED, VPN_ACCESS_RESTORED}]
    return [_undo_saved(db, incident_id, record_id, requested_by) for record_id in record_ids]
