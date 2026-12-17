"""Привязка входящих событий к защищаемым активам."""

import pytest

from app.models import Asset, Event
from app.services.assets import resolve_asset_id
from app.services.ingest import ingest_alert


def _asset(db, name, ip=None):
    asset = Asset(name=name, type="server", criticality="high", ip_addresses=ip)
    db.add(asset)
    db.flush()
    return asset


def test_resolve_unique_explicit_agent(db):
    protected = _asset(db, "protected-host")
    _asset(db, "other-host")
    assert resolve_asset_id(db, "protected-host") == protected.id


@pytest.mark.parametrize("agent_name", [None, "", " ", "unknown-host", "Protected-host"])
def test_resolve_missing_or_unknown_agent(db, agent_name):
    _asset(db, "protected-host")
    assert resolve_asset_id(db, agent_name) is None


def test_resolve_rejects_duplicate_inventory_names(db):
    _asset(db, "shared-name")
    _asset(db, "shared-name")
    assert resolve_asset_id(db, "shared-name") is None


@pytest.mark.parametrize("case", ["unique", "missing", "unknown", "duplicate", "agent_id_only"])
def test_ingest_keeps_source_ip_separate_from_protected_asset(db, case):
    source_ip = "192.0.2.10"
    _asset(db, source_ip, source_ip)  # Matches the source IP and normalized fallback.
    protected_id = _asset(db, "protected-host", "192.0.2.20").id
    payload = {"data": {"srcip": source_ip}}
    if case in {"unique", "duplicate"}:
        payload["agent"] = {"id": "101", "name": "protected-host"}
    if case == "duplicate":
        _asset(db, "protected-host")
    elif case == "unknown":
        payload["agent"] = {"id": "102", "name": "unknown-host"}
    elif case == "agent_id_only":
        _asset(db, "101")
        payload["agent"] = {"id": "101"}

    result, should_analyze = ingest_alert(db, payload)
    event = db.get(Event, result["event_id"])

    assert should_analyze is False
    assert event.src_ip == source_ip
    assert event.asset_id == (protected_id if case == "unique" else None)
