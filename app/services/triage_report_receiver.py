"""Bounded opt-in return for the fixed triage report; no commands or file writes."""

import hashlib
import hmac
import json
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ResponseAction
from app.services.execution import MANAGER_ACCEPTED
from app.services.response_plans import PlanUnavailable, lock_incident
from app.services.triage_artifacts import (
    COMMAND, REPORT_WINDOW, SIGNED_REPORT_SOURCE, ReportInvalid, _Report,
    _attempt_context, _finalize, _non_json, _parse_report, _unique, ensure_triage_route,
)
from app.services.wazuh_api import manager_identity


def sign_report(raw: bytes, *, agent_id: str, key: bytes) -> str:
    signed = b"siem-triage-report-v1\0" + agent_id.encode("ascii") + b"\0" + raw
    return "v1=" + hmac.new(key, signed, hashlib.sha256).hexdigest()


def receive_report(db: Session, *, raw: bytes, agent_id: str) -> int:
    """Reconcile an already authenticated request. Never start or retry the collection."""
    try:
        candidate = _Report.model_validate(json.loads(raw.decode("utf-8"),
                                                     object_pairs_hook=_unique, parse_constant=_non_json))
    except (ValueError, UnicodeError, RecursionError):
        return 422
    if candidate.agent_id != agent_id:
        return 404
    incident = lock_incident(db, candidate.incident_id)
    if incident is None or incident.status not in {"new", "in_progress"}:
        return 404
    records = db.scalars(
        select(ResponseAction).where(
            ResponseAction.incident_id == incident.id,
            ResponseAction.action_type == "collect_evidence",
            ResponseAction.metadata_json["triage"]["request_id"].as_string() == candidate.request_id,
        ).limit(2)
    ).all()
    if len(records) != 1:
        return 404
    record = records[0]
    context = _attempt_context(incident, record)
    if context is None or not record.initiated_by.startswith("manual:"):
        return 404
    meta, route, job = context
    transport = meta.get("wazuh")
    marker = (incident.manual_actions or {}).get("collect_evidence")
    if (route.get("triage_report_source") != SIGNED_REPORT_SOURCE or route["recipient"].get("id") != agent_id
            or route.get("manager") != manager_identity() or not isinstance(transport, dict)
            or transport.get("agent_id") != agent_id or transport.get("command") != COMMAND
            or transport.get("arguments") != ["collect", str(incident.id), candidate.request_id, agent_id]
            or not isinstance(marker, dict) or marker.get("attempt_id") != record.id):
        return 404
    try:
        ensure_triage_route(route)
        started = datetime.fromisoformat(meta["started_at"])
    except (KeyError, TypeError, ValueError, PlanUnavailable):
        return 409
    now = datetime.now(timezone.utc)
    if started.tzinfo is None or not started <= now <= started + REPORT_WINDOW:
        return 410
    if meta.get("state") != MANAGER_ACCEPTED:
        return 409 if meta.get("state") == "dispatching" else 410
    digest = hashlib.sha256(raw).hexdigest()
    if isinstance(job.get("report"), dict):
        previous = job.get("receipt_sha256")
        return 204 if isinstance(previous, str) and hmac.compare_digest(digest, previous) else 409

    try:
        result = _parse_report(raw, job=job, incident_id=incident.id, agent_id=agent_id,
                               platform=route["recipient"]["platform"], started=started, now=now)
    except ReportInvalid:
        return 422
    _finalize(db, incident, record, result, receipt_sha256=digest)
    db.commit()
    return 204
