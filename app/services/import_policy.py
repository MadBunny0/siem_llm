"""Deterministic evidence for the laboratory import validation gate.

Checks the contents and relationship of stored observations. It does not
authenticate their sender or establish compromise.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
import re

from app.init_catalog import GUARDED_IMPORT_RULE
from app.models import CorrelationRule, Event, Incident
from app.services.correlation import check_rule_conditions

_VALIDATION_GROUP = "guarded_import_validation"
_PERSISTENCE_GROUP = "guarded_import_persistence"
_PHASES = {_VALIDATION_GROUP, _PERSISTENCE_GROUP}
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}", re.ASCII)
_MAX_INTERVAL = timedelta(minutes=5)
_FACT_TYPES = {
    (_VALIDATION_GROUP, "rejected"): "validation_rejected",
    (_VALIDATION_GROUP, "accepted"): "validation_accepted",
    (_PERSISTENCE_GROUP, "committed"): "batch_committed",
    (_PERSISTENCE_GROUP, "aborted"): "batch_aborted",
}


@dataclass(frozen=True)
class BatchFact:
    kind: str
    count: int
    alert_identity: tuple[str, str, str]
    timestamp: datetime


def _identifier(value: object) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _scope(event: Event) -> tuple[str, str] | None:
    raw = _dict(event.raw_data)
    groups = _dict(raw.get("rule")).get("groups")
    # Only the contract-specific phases enter this check. An ambiguous event
    # with both phase tags remains in scope and then fails _fact.
    if not isinstance(groups, list) or not any(isinstance(g, str) and g in _PHASES for g in groups):
        return None
    data = _dict(raw.get("data"))
    pipeline, batch = data.get("import_pipeline"), data.get("import_batch_id")
    return (pipeline, batch) if _identifier(pipeline) and _identifier(batch) else None


def _fact(event: Event) -> BatchFact | None:
    if _scope(event) is None:
        return None
    raw = _dict(event.raw_data)
    groups = _dict(raw.get("rule")).get("groups")
    if not isinstance(groups, list) or not all(isinstance(g, str) for g in groups):
        return None
    matched = [group for group in groups if group in _PHASES]
    if len(matched) != 1:
        return None
    phase = matched[0]
    data = _dict(raw.get("data"))
    validation = phase == _VALIDATION_GROUP
    if (validation and ("commit_result" in data or "written_rows" in data)
            or not validation and ("validation_result" in data or "invalid_rows" in data)):
        return None
    outcome = data.get("validation_result" if validation else "commit_result")
    count = data.get("invalid_rows" if validation else "written_rows")
    kind = _FACT_TYPES.get((phase, outcome)) if isinstance(outcome, str) else None
    if (kind is None or type(count) is not int or not 0 <= count <= 1_000_000_000
            or (count > 0) != (kind in {"validation_rejected", "batch_committed"})):
        return None
    origin = (_dict(raw.get("manager")).get("name"), _dict(raw.get("agent")).get("id"), raw.get("id"))
    if not all(_identifier(part) for part in origin):
        return None
    try:
        raw_time = raw.get("timestamp")
        if not isinstance(raw_time, str):
            return None
        timestamp = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
    except ValueError:
        return None
    if timestamp.utcoffset() is None or event.timestamp != timestamp:
        return None
    return BatchFact(kind, count, origin, timestamp)


def model_facts(events: list[Event], asset_id: int | None) -> dict[int, dict]:
    """Offer compact facts, hiding actual pipeline, batch and origin identifiers."""
    if asset_id is None:
        return {}
    aliases: dict[tuple[str, str], int] = {}
    mapped = {}
    for event in events:
        if event.asset_id != asset_id:
            continue
        scope, fact = _scope(event), _fact(event)
        if scope is None or fact is None:
            continue
        alias = aliases.setdefault(scope, len(aliases) + 1)
        mapped[event.id] = {"batch_ref": alias, "kind": fact.kind, "record_count": fact.count}
    return mapped


def check_model_verdict(incident: Incident, rule: CorrelationRule | None, model_output: dict) -> dict:
    """Recheck full stored episode under the incident lock, never only the prompt."""
    if model_output.get("verdict") != "true_positive":
        return {"state": "not_applicable", "detail": "Нет вердикта True Positive для проверки правила повышения.",
                "evidence_event_ids": []}
    if (incident.asset_id is None or rule is None or not rule.is_active
            or rule.name != GUARDED_IMPORT_RULE["name"] or rule.id != incident.rule_id):
        # Правило автоповышения относится только к контролируемому импорту; вердикт
        # модели по обычному инциденту эта сверка не подтверждает и не опровергает.
        return {"state": "not_applicable", "detail": "Сверка пары «валидация отклонила → запись выполнена» "
                "относится к контролируемому импорту и к этому инциденту не применяется.",
                "evidence_event_ids": []}
    denied = {
        "state": "not_confirmed",
        "detail": "SIEM не нашла однозначную пару «валидация отклонила → запись выполнена» для одной партии на этом активе.",
        "evidence_event_ids": [],
    }

    phase_ids = {ref["kind"]: ref["event_id"] for ref in model_output["fact_refs"]}
    supported = {"validation_rejected", "batch_committed"}
    if len(model_output["fact_refs"]) != 2 or phase_ids.keys() != supported:
        return denied
    event_ids = [phase_ids["validation_rejected"], phase_ids["batch_committed"]]
    anchor = (incident.severity_factors or {}).get("formation_anchor_event_id")
    if len(set(event_ids)) != 2 or type(anchor) is not int or anchor not in event_ids:
        return denied
    stored = {event.id: event for event in incident.events if event.asset_id == incident.asset_id}
    if any(key not in stored for key in event_ids):
        return denied
    rejected, committed = (stored[key] for key in event_ids)
    scope = _scope(rejected)
    if (scope is None or _scope(committed) != scope
            or not all(check_rule_conditions(rule, event) for event in (rejected, committed))):
        return denied
    # Include conflicting or malformed records from the whole incident, even if
    # GLM did not see/select them; ambiguous repeats never confirm a violation.
    if {event.id for event in stored.values() if _scope(event) == scope} != set(event_ids):
        return denied
    first, later = _fact(rejected), _fact(committed)
    if (first is None or later is None or first.kind != "validation_rejected"
            or later.kind != "batch_committed" or first.alert_identity[:2] != later.alert_identity[:2]
            or first.alert_identity[2] == later.alert_identity[2]
            or not timedelta(0) < later.timestamp - first.timestamp <= _MAX_INTERVAL):
        return denied
    return {
        "state": "confirmed",
        "detail": "По записям стенда одна валидация отклонила партию, а отдельная запись затем зафиксировала сохранение строк этой партии на том же активе.",
        "evidence_event_ids": event_ids,
        "facts": model_output["fact_refs"],
        "rule_id": rule.id,
        "rule": GUARDED_IMPORT_RULE["name"],
        "asset_id": incident.asset_id,
    }
