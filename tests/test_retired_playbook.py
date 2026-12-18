from app.main import app
from app.models import Playbook, User, ValidationPolicy
from app.services.auth import get_current_user
from app.services.playbook import load_playbook_by_action

API = "/api/v1"


def test_retired_catalog_and_policy_preserve_existing_rows(client, db_session):
    retired = Playbook(
        name="historical-mixed", trigger_conditions={}, allowed_actions=["block_ip"],
        steps=[{"action": "Disable_Account"}], is_active=True,
    )
    old_policy = ValidationPolicy(severity="critical", allowed_actions=["monitor", "disable_account"])
    actor = User(username="retirement-tester", role="admin", password_hash="synthetic")
    db_session.add_all([retired, old_policy, actor])
    db_session.commit()
    actor_id = actor.id
    app.dependency_overrides[get_current_user] = lambda: User(id=actor_id, username="retirement-tester", role="admin")
    retired_id = retired.id
    policy_id = old_policy.id

    assert load_playbook_by_action(db_session, "block_ip") is None
    assert load_playbook_by_action(db_session, "disable_account") is None
    assert all(row["id"] != retired_id for row in client.get(f"{API}/playbooks").json())
    for payload in [
        {"name": "disable_account"},
        {"name": "mixed", "allowed_actions": ["block_ip", "disable_account"]},
        {"name": "mixed", "steps": [{"action": "disable_account"}]},
    ]:
        assert client.post(f"{API}/playbooks", json=payload).status_code == 422
    created = client.post(f"{API}/playbooks", json={"name": "allowed", "allowed_actions": ["block_ip"]})
    assert created.status_code == 200
    assert client.put(f"{API}/playbooks/{created.json()['id']}",
                      json={"name": "new", "steps": [{"action": "disable_account"}]}).status_code == 422
    assert client.delete(f"{API}/playbooks/{retired_id}").status_code == 404

    policies = client.get(f"{API}/validation-policy").json()
    assert next(row for row in policies if row["id"] == policy_id)["allowed_actions"] == ["monitor"]
    db_session.expire_all()
    assert db_session.get(Playbook, retired_id).name == "historical-mixed"
    assert db_session.get(ValidationPolicy, policy_id).allowed_actions == ["monitor", "disable_account"]
