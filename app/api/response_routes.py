"""Ledger view: pending and unverified effects are not attested endpoint state."""

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.db import get_db
from app.models import Incident, ResponseAction, User
from app.schemas import ResponsesStateAction, ResponsesStateItem
from app.services.auth import get_current_user
from app.services.execution import LEGACY_UNVERIFIED, NOT_STARTED, WAZUH_AR_COMMANDS
from app.services.validation import PASSIVE_ACTIONS

router = APIRouter()

# действия, попадающие в сводку: активные AR-реакции + пассивные отметки
TRACKED_ACTIONS = set(WAZUH_AR_COMMANDS) | PASSIVE_ACTIONS


@router.get("/responses/state", response_model=list[ResponsesStateItem])
def responses_state(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Delivery/rollback status of recorded responses, grouped by saved asset."""
    records = db.scalars(
        select(ResponseAction)
        .options(joinedload(ResponseAction.incident).joinedload(Incident.asset))
        .where(
            # отсутствие ключа/NULL-метадата → NULL → строка отсекается;
            # семантика прежнего питоновского фильтра сохранена. as_string()
            # обязателен: сырой JSON-путь SQLite оборачивает в JSON_QUOTE,
            # и IS NULL по отсутствующему ключу не срабатывает
            ResponseAction.metadata_json["mode"].as_string() == "real",
            ResponseAction.metadata_json["undone_at"].as_string().is_(None),
        )
        .order_by(ResponseAction.executed_at.asc())
    ).all()
    grouped: dict[tuple[str, int], list[ResponsesStateAction]] = {}
    for record in records:
        metadata = record.metadata_json or {}
        state = metadata.get("state", LEGACY_UNVERIFIED)
        if metadata.get("mode") != "real" or metadata.get("undone_at") or state == NOT_STARTED:
            continue
        if record.action_type not in TRACKED_ACTIONS:
            continue
        incident = record.incident
        asset_name = ((metadata.get("route") or {}).get("scope") or {}).get("asset_name")
        if not asset_name:
            asset_name = incident.asset.name if incident is not None and incident.asset else "—"
        incident_id = incident.id if incident is not None else record.incident_id
        key = (asset_name, incident_id)
        grouped.setdefault(key, []).append(
            ResponsesStateAction(
                action=record.action_type,
                state=state,
                rollback_state=(metadata.get("rollback") or {}).get("state"),
                target=metadata.get("target"),
                at=record.executed_at,
                by=metadata.get("requested_by"),
            )
        )
    return [
        ResponsesStateItem(asset=asset, incident_id=incident_id, actions=actions)
        for (asset, incident_id), actions in sorted(
            grouped.items(), key=lambda kv: (kv[0][0], -kv[0][1])
        )
    ]
