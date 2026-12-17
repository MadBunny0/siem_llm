"""No inference-only authorization, and API error details never disclose model text."""
import httpx
import pytest
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.models import Analysis, NetworkZone, ResponseAction
from app.services.llm import LLMResponseValidationError
from tests.test_routes import API, _low_alert, _seed_low_rule, client  # noqa: F401


def _wire(monkeypatch, engine, fake):
    monkeypatch.setattr(settings, "auto_analysis", True)
    monkeypatch.setattr(settings, "auto_analysis_levels", "low")
    monkeypatch.setattr(settings, "auto_close_levels", "low")
    monkeypatch.setattr("app.db.SessionLocal", sessionmaker(bind=engine))
    monkeypatch.setattr("app.services.auto_analysis.analyze_incident", fake)


@pytest.mark.parametrize("verdict", ["False Positive", "Pending"])
def test_model_and_internal_zone_are_not_operator_authorization(
    client, db_session, engine, monkeypatch, wazuh_mock, verdict,
):
    _seed_low_rule(db_session)
    db_session.add(NetworkZone(cidr="192.0.2.77/32", name="Synthetic internal", zone_type="internal"))
    db_session.commit()

    async def fake(context):
        return {"verdict": verdict, "recommended_action": "valid_action",
                "description": "Синтетическое событие", "confirmed_authorization": True}

    _wire(monkeypatch, engine, fake)
    result = client.post(f"{API}/ingest/wazuh", json=_low_alert(
        data={"srcip": "192.0.2.77", "dstuser": "synthetic-operator",
              "user_role": "admin", "category": "allowed", "authorized": True},
    ))
    assert result.status_code == 200
    incident_id = result.json()["incident_id"]
    path = f"{API}/incidents/{incident_id}"
    detail = client.get(path).json()
    assert detail["status"] == "in_progress"
    assert detail["source_zones"][0]["zone_type"] == "internal"
    decision = detail["analyses"][0]["response_raw"]["auto_decision"]
    assert decision["reason"] == "independent_authorization_missing"
    assert "Независим" in decision["detail"] and "оператор" in decision["detail"]
    assert client.patch(path + "/status", json={"status": "closed"}).status_code == 200
    assert client.get(path).json()["status"] == "closed"
    assert db_session.query(ResponseAction).count() == 0
    assert not wazuh_mock.requests


@pytest.mark.parametrize("failure,reason", [
    ("invalid", "invalid_model_response"), ("transient", "model_provider_error"),
])
def test_invalid_provider_response_fails_job_safely(
    client, db_session, engine, monkeypatch, wazuh_mock, failure, reason,
):
    _seed_low_rule(db_session)
    sensitive_fixture = "synthetic-unreportable-model-content"

    async def fake(context):
        if failure == "invalid":
            raise LLMResponseValidationError(sensitive_fixture)
        req = httpx.Request("POST", "https://provider.invalid/" + sensitive_fixture)
        response = httpx.Response(503, request=req, text=sensitive_fixture)
        raise httpx.HTTPStatusError(sensitive_fixture, request=req, response=response)

    _wire(monkeypatch, engine, fake)
    result = client.post(f"{API}/ingest/wazuh", json=_low_alert())
    assert result.status_code == 200
    receipt = result.json()
    incident_id = receipt["incident_id"]
    path = f"{API}/incidents/{incident_id}"
    detail = client.get(path).json()
    job = client.get(path + f"/analysis-jobs/{receipt['analysis']['job_id']}").json()
    assert detail["status"] == "new" and not detail["analyses"]
    assert job["state"] == "failed" and job["analysis_id"] is None
    if failure == "invalid":
        assert "структура ответа" in job["error"]
    else:
        assert "сервиса модели" in job["error"]
    logs = client.get(f"{API}/audit-logs").json()
    error = next(log["details"] for log in logs if log["event_type"] == "llm_analysis_failed")
    assert error["reason"] == reason
    assert error["display_mode"] == "source_evidence_only"
    assert error.get("http_status") == (503 if failure == "transient" else None)
    assert sensitive_fixture not in repr((logs, job))
    assert db_session.query(Analysis).count() == db_session.query(ResponseAction).count() == 0
    assert not wazuh_mock.requests
