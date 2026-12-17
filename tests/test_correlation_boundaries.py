from app.models import Asset
from tests.test_routes import API, client, make_alert, seed_rule


def _seed(db, name, group, tactic=None):
    seed_rule(db, name=name, mitre_tactic=tactic, conditions=[
        {"field": "event_type", "operator": "eq", "value": group},
    ])


def _post(client, group, level=3, ip="192.0.2.1", rule_id="100", **overrides):
    alert = make_alert(
        rule={"id": rule_id, "groups": [group], "level": level, "description": group},
        data={"srcip": ip},
        **overrides,
    )
    response = client.post(f"{API}/ingest/wazuh", json=alert)
    assert response.status_code == 200
    return response.json()


def test_high_winner_cannot_be_absorbed_and_same_rule_combines(client, db_session):
    _seed(db_session, "lab-low", "marker-low", "reconnaissance")
    _seed(db_session, "lab-high", "marker-high", "privilege_escalation")
    low = _post(client, "marker-low")
    high = _post(client, "marker-high", level=7)
    assert low["severity"] == "low"
    assert high["severity"] == "high" and high["incident_id"] != low["incident_id"]
    next_high = _post(client, "marker-high", level=8)
    assert next_high["incident_id"] == high["incident_id"]
    assert _post(client, "marker-high", level=8)["duplicate"]


def test_startup_is_telemetry_and_cannot_name_another_incident(client, db_session):
    db_session.add(Asset(name="test-host", type="server", criticality="low"))
    db_session.commit()
    _seed(db_session, "lab-startup-broad", "ossec")
    _seed(db_session, "lab-canary", "marker-canary")
    startup = _post(client, "ossec", rule_id="501")
    assert not startup["correlated"]
    triggered = _post(client, "marker-canary", level=7)
    detail = client.get(f"{API}/incidents/{triggered['incident_id']}").json()
    assert detail["title"] == "marker-canary"
    assert detail["asset"]["name"] == "test-host"
    assert len(detail["events"]) == 2
    assert detail["severity_factors"]["evidence_count"] == 1


def test_explicit_followup_links_only_direct_actor_peer(client, db_session):
    _seed(db_session, "brute_force_attempts", "marker-original", "credential_access")
    _seed(db_session, "brute_force_succeeded", "marker-followup", "credential_access")
    first = _post(client, "marker-original")
    same = _post(client, "marker-followup")
    other = _post(client, "marker-followup", ip="192.0.2.2")
    assert same["incident_id"] == first["incident_id"]
    assert other["incident_id"] != first["incident_id"]
