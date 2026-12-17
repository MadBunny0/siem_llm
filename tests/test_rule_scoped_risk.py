"""Риск и пороги корреляции учитывают доказательства, а не весь контекст."""

from datetime import datetime, timedelta, timezone

import pytest

from app.models import Asset, AuditLog
from tests.test_routes import API, client, make_alert, seed_rule


def _seed(db, group, **kwargs):
    return seed_rule(
        db,
        name=f"{group}-rule",
        conditions=[{"field": "event_type", "operator": "eq", "value": group}],
        **kwargs,
    )


def _alert(client, group, level, minutes=0, source="192.0.2.10", agent="test-host"):
    base = datetime(2026, 1, 1, 10, tzinfo=timezone.utc)
    response = client.post(
        f"{API}/ingest/wazuh",
        json=make_alert(
            timestamp=(base + timedelta(minutes=minutes)).isoformat(),
            rule={"level": level, "groups": [group]},
            data={"srcip": source},
            agent={"name": agent, "id": "101"},
        ),
    )
    assert response.status_code == 200
    return response.json()


def _detail(client, incident_id):
    response = client.get(f"{API}/incidents/{incident_id}")
    assert response.status_code == 200
    return response.json()


def test_threshold_does_not_count_other_event_types_or_other_scope(client, db_session):
    _seed(db_session, "auth-fail", min_events=2)
    assert not _alert(client, "auth-fail", 5, source="192.0.2.99")["correlated"]
    assert not _alert(client, "other-event", 14)["correlated"]
    assert not _alert(client, "auth-fail", 5, minutes=1)["correlated"]
    same_rule = _alert(client, "auth-fail", 5, minutes=2)
    assert same_rule["correlated"]
    detail = _detail(client, same_rule["incident_id"])
    # The unrelated event type may remain context, but not a threshold vote.
    assert detail["severity_factors"]["evidence_count"] == 2


def test_context_does_not_change_formation_tactic_score_or_evidence(client, db_session):
    _seed(db_session, "formation", mitre_tactic="initial_access")
    _seed(db_session, "other-event", mitre_tactic="impact")
    initial = _alert(client, "formation", 3)
    contextual = _alert(client, "other-event", 15, minutes=1)
    assert contextual["incident_id"] == initial["incident_id"]
    assert contextual["risk_score"] == initial["risk_score"]
    assert contextual["severity"] == initial["severity"]
    detail = _detail(client, contextual["incident_id"])
    assert len(detail["events"]) == 2
    assert detail["severity_factors"]["evidence_count"] == 1
    assert detail["severity_factors"]["formation_anchor_event_id"] == initial["event_id"]
    assert detail["severity_factors"]["mitre"]["tactic"] == "initial_access"


def test_relevant_later_event_refreshes_one_persisted_score_and_breakdown(client, db_session):
    _seed(db_session, "formation")
    first = _alert(client, "formation", 3)
    new = _alert(client, "formation", 13, minutes=1)
    assert new["incident_id"] == first["incident_id"]
    assert new["risk_score"] > first["risk_score"]
    assert new["severity"] != first["severity"]
    detail = _detail(client, new["incident_id"])
    assert detail["risk_score"] == detail["severity_factors"]["risk"]["score"] == new["risk_score"]
    assert detail["severity"] == detail["severity_factors"]["severity"] == new["severity"]
    assert detail["severity_factors"]["evidence_count"] == 2
    log = db_session.query(AuditLog).filter_by(
        incident_id=new["incident_id"], event_type="risk_calculated"
    ).order_by(AuditLog.id.desc()).first()
    assert log.details["risk_score"] == new["risk_score"]
    assert log.details["severity"] == new["severity"]


@pytest.mark.parametrize("change_rule", ["delete", "edit"])
def test_removed_formation_evidence_retains_last_assessment(client, db_session, change_rule):
    original_rule = _seed(db_session, "formation")
    _seed(db_session, "other-event")
    first = _alert(client, "formation", 3)
    before = _detail(client, first["incident_id"])
    if change_rule == "delete":
        db_session.delete(original_rule)
    else:
        original_rule.conditions = [{"field": "event_type", "value": "other-event"}]
    db_session.commit()
    latest = _alert(client, "other-event", 15, minutes=1)
    assert latest["incident_id"] == first["incident_id"]
    after = _detail(client, first["incident_id"])
    assert (latest["risk_score"], latest["severity"]) == (before["risk_score"], before["severity"])
    assert after["severity_factors"] == before["severity_factors"]
    assert db_session.query(AuditLog).filter_by(
        incident_id=first["incident_id"], event_type="risk_assessment_retained"
    ).count() == 1


def test_protected_asset_context_cannot_bridge_into_formation_risk(client, db_session):
    db_session.add(Asset(name="asset-b", type="server", criticality="medium"))
    db_session.commit()
    _seed(db_session, "formation")
    _seed(db_session, "other-event")
    first = _alert(client, "formation", 3)
    # This overlay matches the formation source but introduces another asset.
    overlay = _alert(client, "other-event", 4, minutes=1, agent="asset-b")
    assert overlay["incident_id"] == first["incident_id"]
    # This additional event matches the formation rule, and relates to the
    # overlay via asset-b, but shares no correlation attribute with first.
    bridged = _alert(client, "formation", 15, minutes=2, source="192.0.2.20", agent="asset-b")
    assert bridged["incident_id"] == first["incident_id"]
    assert bridged["risk_score"] == first["risk_score"]
    assert _detail(client, first["incident_id"])["severity_factors"]["evidence_count"] == 1
