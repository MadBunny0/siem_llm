"""Frozen scope for a human-approved response; no command is sent here."""

from ipaddress import ip_address

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models import Analysis, Incident, ResponsePlan
from app.services.wazuh_api import WazuhAPIError, WazuhClient, is_agent_id, manager_identity


class PlanUnavailable(Exception):
    """The available evidence cannot safely establish an action or recipient."""


def lock_incident(db: Session, incident_id: int) -> Incident | None:
    """Serialize plan claims and new analysis versions on the same row.

    A no-op write works with both PostgreSQL (row lock) and SQLite (writer
    lock). Refresh the scope after acquiring it, not from an earlier read.
    """
    db.execute(
        update(Incident)
        .where(Incident.id == incident_id)
        .values(updated_at=Incident.updated_at)
        .execution_options(synchronize_session=False)
    )
    incident = db.get(Incident, incident_id, populate_existing=True)
    if incident is not None:
        db.expire(incident, ["asset", "events"])
    return incident


def analysis_version(db: Session, incident_id: int) -> int:
    return db.scalar(
        select(Analysis.id).where(Analysis.incident_id == incident_id)
        .order_by(Analysis.id.desc()).limit(1)
    ) or 0


def _statement_values(raw: dict, keys: tuple[str, ...]) -> set[str]:
    return {
        value.strip() for key in keys
        if isinstance(value := raw.get(key), str) and value.strip()
    }


def response_scope(incident: Incident, action: str) -> dict:
    """Separate evidence/actor, protected asset, action target, and agent hint.

    Do not use Event.source (can fall back to the actor's IP) or the latest
    nonempty event value; neither establishes a unique, attributable route.
    """
    asset = incident.asset
    if asset is None or not incident.events:
        raise PlanUnavailable("Защищаемый актив или подтверждающие события не определены")

    observed_agent_ids, source_ips, accounts = set(), set(), set()
    for event in incident.events:
        raw = event.raw_data if isinstance(event.raw_data, dict) else {}
        agent = raw.get("agent")
        if (
            not isinstance(agent, dict) or agent.get("name") != asset.name
            or event.asset_id not in (None, asset.id)
        ):
            raise PlanUnavailable("События не указывают на одного агента защищаемого актива")
        raw_id = agent.get("id")
        if raw_id is not None:
            event_agent_id = str(raw_id)
            if not is_agent_id(event_agent_id):
                raise PlanUnavailable("В событии нет допустимого ID агента")
            observed_agent_ids.add(event_agent_id)
        data = raw.get("data")
        if not isinstance(data, dict):
            continue
        for ip in _statement_values(data, ("srcip", "src_ip")):
            try:
                source_ips.add(str(ip_address(ip)))
            except ValueError:
                if action == "block_ip":
                    raise PlanUnavailable("IP источника в событии некорректен") from None
        accounts.update(_statement_values(data, ("dstuser", "user")))

    if len(observed_agent_ids) > 1:
        raise PlanUnavailable("События содержат разные ID агентов")
    if action == "block_ip":
        candidates = source_ips
    elif action in {"disable_account", "terminate_vpn"}:
        candidates = accounts
    elif action == "isolate_host":
        candidates = {asset.name}
    elif action in {"monitor", "collect_evidence"}:
        candidates = {str(incident.id)}
    else:
        raise PlanUnavailable("Для действия нет поддерживаемого плана реагирования")
    if len(candidates) != 1:
        raise PlanUnavailable("Для действия нет единственной цели в событиях")
    target = next(iter(candidates))
    if not target.isprintable():
        raise PlanUnavailable("Цель в событиях не может быть использована")

    return {
        "asset_id": asset.id, "asset_name": asset.name,
        "event_ids": sorted(event.id for event in incident.events),
        "source_ips": sorted(source_ips), "target": target,
        "observed_agent_id": next(iter(observed_agent_ids), None),
    }


def prepare_route(scope: dict) -> dict:
    """Resolve the only matching recipient once, before showing the plan."""
    try:
        with WazuhClient() as client:
            recipient = client.find_agent(scope["asset_name"])
    except WazuhAPIError as exc:
        raise PlanUnavailable("Не удалось проверить агента в реестре менеджера") from exc
    if not recipient or scope["observed_agent_id"] not in (None, recipient["id"]):
        raise PlanUnavailable("Реестр менеджера не подтвердил единственного агента актива")
    return {"scope": scope, "recipient": recipient, "manager": manager_identity()}


def public_plan(plan: ResponsePlan) -> dict:
    scope, recipient = plan.route["scope"], plan.route["recipient"]
    return {
        "id": plan.id, "action": plan.action, "analysis_version": plan.analysis_version,
        "requires_confirmation": plan.requires_confirmation,
        "target": scope["target"], "asset_name": scope["asset_name"],
        "source_ips": scope["source_ips"],
        "agent_id": recipient["id"], "agent_name": recipient["name"],
    }


def plan_fingerprint(route: dict) -> tuple:
    """Deduplicate unresolved sends to the same manager/recipient/target."""
    return route["manager"], route["recipient"]["id"], route["scope"]["target"]
