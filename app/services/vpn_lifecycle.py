"""Administrator recovery for a frozen VPN response attempt."""

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy.orm import Session

from app.models import Incident, ResponseAction, User
from app.services.audit import audit
from app.services.execution import (
    DISPATCHING, VPN_ACCESS_RESTORED, VPN_BLOCKED_NO_SESSION, VPN_BLOCKED_SESSION_UNVERIFIED,
    VPN_LIFECYCLE_STATES, VPN_RESTORE_UNVERIFIED, VPN_SESSION_DISCONNECTED,
    dispatch_vpn_stages, _mark, disconnect_vpn, vpn_operation_guard,
)
from app.services.response_plans import lock_incident
from app.services.vpn_control import VPN_ACTION, VPNControlError, VPNControlRejected, valid_vpn_route, vpn_effect

_OBSERVATION_TTL = timedelta(minutes=2)
_OWN_BLOCK_STATES = {"blocked_session_active", "blocked_session_absent", "blocked_session_unknown"}
_OBSERVATION_DETAILS = {
    "clear": "Контроллер подтвердил отсутствие запрета для этого сертификата.",
    "blocked_session_active": "VPN-доступ заблокирован, сессия ещё активна.",
    "blocked_session_absent": "VPN-доступ заблокирован, активных сессий нет.",
    "blocked_session_unknown": "VPN-доступ заблокирован, состояние сессии не подтверждено.",
    "foreign_block": "Контроллер обнаружил запрет другой операции.",
    "status_unknown": "Контроллер не смог подтвердить состояние VPN.",
    "restored": "VPN-доступ восстановлен, запрет снят.",
}


class VPNAttemptUnavailable(Exception):
    """The incident or a recoverable VPN attempt was not found."""


class VPNLifecycleConflict(Exception):
    """A concurrent operation or changed state requires a fresh observation."""


def _attempt(db: Session, incident_id: int, attempt_id: int) -> ResponseAction:
    record = db.get(ResponseAction, attempt_id, populate_existing=True)
    if record is None or record.incident_id != incident_id or record.action_type != VPN_ACTION:
        raise VPNAttemptUnavailable
    metadata = record.metadata_json or {}
    job = metadata.get("vpn")
    operation_id = job.get("operation_id") if isinstance(job, dict) else None
    if (
        metadata.get("mode") != "real" or metadata.get("state") not in VPN_LIFECYCLE_STATES
        or not valid_vpn_route(metadata.get("route"))
        or not isinstance(job, dict) or not isinstance(job.get("revocation"), str)
        or not isinstance(job.get("session"), str)
        or not isinstance(operation_id, str) or len(operation_id) != 32
        or any(char not in "0123456789abcdef" for char in operation_id)
    ):
        raise VPNAttemptUnavailable
    return record


def _save(db: Session, incident: Incident, record: ResponseAction, admin: User, *,
          event: str, changes: dict, state: str, detail: str) -> None:
    saved = record.metadata_json
    identity = saved["route"]["vpn"]
    record.metadata_json = {
        **saved, "vpn": {**saved["vpn"], **changes},
        "state": state, "delivery_detail": detail,
    }
    record.result = detail
    marker = (incident.manual_actions or {}).get(VPN_ACTION) or {}
    if marker.get("attempt_id") == record.id:
        _mark(incident, record.id, VPN_ACTION, record.metadata_json)
    binding = identity["binding"]
    audit(event, {
        "attempt_id": record.id, "operation_id": saved["vpn"]["operation_id"], "action": VPN_ACTION,
        "by": admin.username, "original_requester": saved.get("requested_by"), "state": state,
        "server": identity["server"], "asset_id": binding["asset_id"], "target": binding["account"],
        "certificate_serial": binding["serial"], "certificate_fingerprint": binding["fingerprint"],
        **changes,
    }, db=db, incident_id=incident.id, user_id=admin.id)
    db.commit()


def _status(route: dict, operation_id: str) -> str:
    try:
        return vpn_effect("status", route, operation_id)
    except VPNControlError:
        return "status_unknown"


def _available(saved: dict, observed: str, incident_open: bool) -> list[str]:
    job = saved["vpn"]
    restoring = (job.get("restore") or {}).get("state") in {"requested", "unverified", "rejected"}
    if observed in _OWN_BLOCK_STATES:
        return (["continue"] if incident_open and observed == "blocked_session_active" and not restoring else []) + ["restore"]
    if (
        observed == "clear" and incident_open and not restoring
        and job["revocation"] in {"pending", "requested", "unverified"}
        and job["session"] == "not_requested"
    ):
        return ["continue"]
    return []


def _observe(db: Session, incident: Incident, record: ResponseAction, admin: User, observed: str) -> dict:
    saved = record.metadata_json
    job, identity = saved["vpn"], saved["route"]["vpn"]
    binding = identity["binding"]
    observation = {"id": uuid4().hex, "at": datetime.now(timezone.utc).isoformat(),
                   "controller_state": observed, "user_id": admin.id}
    state = saved["state"]
    changes = {"observation": observation}
    if observed == "restored":
        state = VPN_ACCESS_RESTORED
        changes["restore"] = {**(job.get("restore") or {}), "state": "verified"}
    elif observed in _OWN_BLOCK_STATES and state != VPN_RESTORE_UNVERIFIED:
        state = VPN_BLOCKED_SESSION_UNVERIFIED
        changes["revocation"] = "verified"
        if observed == "blocked_session_absent":
            state = VPN_SESSION_DISCONNECTED if job["session"] == "disconnected" else VPN_BLOCKED_NO_SESSION
            changes["session"] = "disconnected" if state == VPN_SESSION_DISCONNECTED else "no_session"
    result = {
        "attempt_id": record.id, "state": state, "controller_state": observed, "observation_id": observation["id"],
        "available_operations": _available(saved, observed, incident.status != "closed"),
        "asset_name": binding["asset_name"], "account": binding["account"], "server": identity["server"],
        "certificate_serial": binding["serial"], "certificate_fingerprint": binding["fingerprint"],
        "detail": _OBSERVATION_DETAILS[observed],
    }
    _save(db, incident, record, admin, event="vpn_status_observed", changes=changes,
          state=state, detail=result["detail"])
    return result


def _check_observation(observation: dict, observation_id: str | None, admin: User) -> None:
    if not observation_id or observation.get("id") != observation_id or observation.get("user_id") != admin.id:
        raise VPNLifecycleConflict("Сначала проверьте состояние VPN заново.")
    if datetime.now(timezone.utc) - datetime.fromisoformat(observation["at"]) > _OBSERVATION_TTL:
        raise VPNLifecycleConflict("Срок проверки состояния истёк. Проверьте состояние VPN заново.")


def _continue(db: Session, incident: Incident, record: ResponseAction, admin: User, observed: str) -> None:
    incident_id, attempt_id = incident.id, record.id
    blocked = observed == "blocked_session_active"
    changes = {"observation": None, "stage_operator": admin.username,
               "revocation": "verified" if blocked else "pending", "session": "not_requested"}
    _save(db, incident, record, admin, event="vpn_continuation_confirmed", changes=changes,
          state=VPN_BLOCKED_SESSION_UNVERIFIED if blocked else DISPATCHING,
          detail="Администратор подтвердил продолжение отключения VPN.")
    if blocked:
        disconnect_vpn(db, incident_id, attempt_id)
    else:
        dispatch_vpn_stages(db, incident_id, attempt_id)


def _restore(db: Session, incident: Incident, record: ResponseAction, admin: User) -> None:
    incident_id, attempt_id = incident.id, record.id
    saved = record.metadata_json
    route, operation_id = saved["route"], saved["vpn"]["operation_id"]
    restore = {"state": "requested", "by": admin.username, "at": datetime.now(timezone.utc).isoformat()}
    _save(db, incident, record, admin, event="vpn_restore_requested",
          changes={"observation": None, "restore": restore}, state=VPN_RESTORE_UNVERIFIED,
          detail="Запрошено восстановление VPN-доступа.")
    try:
        returned = vpn_effect("restore", route, operation_id)
    except VPNControlRejected:
        returned = "restore_rejected"
    except VPNControlError:
        returned = "restore_unknown"
    incident = lock_incident(db, incident_id)
    record = _attempt(db, incident_id, attempt_id)
    restored = returned == "restored"
    restore_state = {"restored": "verified", "restore_unknown": "unverified", "restore_rejected": "rejected"}[returned]
    detail = _OBSERVATION_DETAILS["restored"] if restored else "Восстановление VPN не подтверждено. Проверьте состояние."
    _save(db, incident, record, admin, event="vpn_restore_outcome",
          changes={"restore": {**restore, "state": restore_state}}, state=VPN_ACCESS_RESTORED if restored else VPN_RESTORE_UNVERIFIED,
          detail=detail)


def operate_vpn(db: Session, incident_id: int, attempt_id: int, admin: User, operation: str,
                *, observation_id: str | None = None,
                validate_continue: Callable[[Incident, ResponseAction], None] | None = None) -> dict:
    """Hold the certificate guard across status revalidation and any committed effect."""
    record = _attempt(db, incident_id, attempt_id)
    route = record.metadata_json["route"]
    db.rollback()  # Release the read connection before acquiring the separate certificate guard.
    with vpn_operation_guard(db, route) as acquired:
        if not acquired:
            raise VPNLifecycleConflict("Операция с этим VPN-сертификатом уже выполняется.")
        incident = lock_incident(db, incident_id)
        if incident is None:
            raise VPNAttemptUnavailable
        record = _attempt(db, incident_id, attempt_id)
        saved = record.metadata_json
        if saved["route"] != route:
            raise VPNLifecycleConflict("Привязка VPN изменилась.")
        job = saved["vpn"]
        if operation != "status":
            observation = job.get("observation") or {}
            _check_observation(observation, observation_id, admin)
            if operation not in _available(saved, observation["controller_state"], incident.status != "closed"):
                raise VPNLifecycleConflict("Это действие недоступно для подтверждённого состояния VPN.")
            if operation == "continue":
                if validate_continue is None:
                    raise VPNLifecycleConflict("Продолжение отключения VPN не подтверждено.")
                validate_continue(incident, record)
        observed = _status(route, job["operation_id"])
        if operation == "status":
            return _observe(db, incident, record, admin, observed)
        if observed != observation["controller_state"]:
            # Record the newly established state before requiring fresh confirmation.
            refreshed = _observe(db, incident, record, admin, observed)
            return {**refreshed, "detail": f"{refreshed['detail']} Состояние изменилось. Подтвердите действие заново.",
                    "requires_new_confirmation": True}
        if operation == "continue":
            _continue(db, incident, record, admin, observed)
        else:
            _restore(db, incident, record, admin)
        current = db.get(ResponseAction, attempt_id, populate_existing=True).metadata_json
        return {"attempt_id": attempt_id, "state": current["state"], "detail": current["delivery_detail"],
                "available_operations": []}
