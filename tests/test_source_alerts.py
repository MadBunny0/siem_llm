"""Replay evidence and the actual Z.AI request body, using synthetic data only."""

import asyncio
import json

import httpx
import pytest

from app.config import settings
from app.services import llm
from app.services.auto_analysis import _source_alert_context
from app.services.source_alerts import check_source_query


CANARY = "synthetic-confidential-marker"
LEVELS = ("low", "medium", "high", "critical")
CASES = {
    "low": (
        "process.command_line.text: dnsrecon",
        {"process": {"executable": "/usr/bin/dnsrecon", "command_line": f"dnsrecon {CANARY}"}},
        "dnsrecon",
    ),
    "medium": (
        "http.response.status_code: (415 OR 403)",
        {"http": {"response": {"status_code": 415}}},
        "415",
    ),
    "high": (
        'process.executable.text: find AND process.command_line.text: (perm AND ("4000" OR "2000"))',
        {"process": {"executable": "/usr/bin/find", "command_line": f"find {CANARY} -perm -4000",
                     "parent": {"executable": "/bin/bash"}}},
        "4000",
    ),
    "critical": (
        "winlog.event_data.ResponseTicket: (/.*[pP]::[dD].*/ OR /.*[mM][iI][mM][iI][lL][iI][bB].*/)",
        {"winlog": {"event_data": {"ResponseTicket": f"opaque-{CANARY}-MIMILIB-tail"}}},
        "MIMILIB",
    ),
}


def source_case(level):
    query, data, expected = CASES[level]
    return {
        "query": query, "data": data, "message": CANARY, "event": {"original": CANARY},
        "title": CANARY, "note": CANARY, "risk_score": 23, "severity": level,
    }, expected


def incident_context(level):
    source, expected = source_case(level)
    event = {"id": 7, "event_type": CANARY, "message": CANARY, "user": CANARY, "src_ip": "192.0.2.77",
             "ecs": {"full_log": CANARY, "data": {"private": CANARY}}, **_source_alert_context(source)}
    events = [event]
    if level == "medium":
        copy = {**source, "data": {**source["data"], "replay_copy": True}}
        events.append({**event, "id": 8, **_source_alert_context(copy)})
    events.append({"id": 9, "message": CANARY, "ecs": {"full_log": CANARY}})
    return {
        "severity": level, "risk_score": 87, "events": events, "events_total": len(events),
        "asset": {"name": CANARY}, "title": CANARY, "source_zones": [CANARY], "recommendations": [CANARY],
    }, expected


@pytest.mark.parametrize("level", LEVELS)
def test_glm_sends_only_typed_replay_facts(monkeypatch, level):
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "ollama_model", "glm-4.6")
    monkeypatch.setattr(settings, "ollama_url", "https://api.z.ai/api/paas/v4")
    monkeypatch.setattr(settings, "llm_api_key", "synthetic-test-key")
    real_client = httpx.AsyncClient
    context, expected = incident_context(level)
    received = []

    def respond(request):
        assert request.url == httpx.URL("https://api.z.ai/api/paas/v4/chat/completions")
        assert CANARY.encode() not in request.content
        assert b"192.0.2.77" not in request.content
        wire = json.loads(request.content)
        user_content = wire["messages"][1]["content"]
        packet = json.loads(user_content.split("\n", 1)[1])
        received.append(packet)
        assert not {"asset", "title", "source_zones", "recommendations"} & packet.keys()
        compact = level == "low"
        siem = packet["siem_assessment"] if compact else packet
        assert siem["severity"] == level and siem["risk_score"] == 87
        assert siem["events_total"] == len(context["events"])
        first = packet["events"][0]
        id_key = "event_id" if compact else "id"
        assert first[id_key] == 7
        assert first["source_alert"] == {"severity": level, "risk_score": 23}
        assert first["source_check"]["state"] == "matched"
        assert expected in {match["quote"] for match in first["source_check"]["matches"]}
        assert not {"raw_event", "ecs", "user", "src_ip", "timestamp"} & first.keys()
        assert packet["events"][-1] == ({"event_id": 9, "event_type": "", "message": ""}
                                        if compact else {"id": 9})
        if level == "medium":
            assert packet["events"][1]["reported_replay_copy"] is True
        if level == "high":
            assert first["observations"] == {
                "process": "find", "parent_process": "bash", "setuid_mode_filter": True,
            }
        if level == "critical":
            assert [match["quote"] for match in first["source_check"]["matches"]] == ["MIMILIB"]

        answer = {
            "review_focus": "endpoint", "evidence_event_ids": [7], "reported_cause": None,
            "verdict": "pending", "fact_refs": [],
        } if compact else {
            "verdict": "True Positive" if level == "critical" else "Pending",
            "summary": "Учебная запись.", "category": "monitor",
            "confidence_percent": 60, "recommended_action": "block_ip" if level == "critical" else "monitor",
            **{key: [] for key in llm.LIST_KEYS},
        }
        return httpx.Response(200, json={
            "model": "glm-4.6", "choices": [{"finish_reason": "stop",
            "message": {"role": "assistant", "content": json.dumps(answer)}}],
        })

    monkeypatch.setattr(llm.httpx, "AsyncClient", lambda **kwargs: real_client(
        transport=httpx.MockTransport(respond), **kwargs,
    ))
    result = asyncio.run(llm.analyze_incident(context))
    assert len(received) == 1
    assert (result.get("assessment") is not None) == (level == "low")
    if level == "critical":
        assert result["verdict"] == "Pending"
        assert result["recommended_action"] == "monitor"
        assert result["source_verdict_check"] == {"state": "opaque_match_only", "model_verdict": "True Positive"}


@pytest.mark.parametrize(("query", "data", "state"), [
    ("message: test", {"message": "different"}, "no_match"),
    ("message: test AND unavailable: test", {"message": "test"}, "unverifiable"),
    ("unavailable: test OR message: test", {"message": "test"}, "matched"),
    ("message: test AND NOT other: test", {"message": "test"}, "unverifiable"),
    ("event.original: test", {"event": {"original": "test"}}, "matched"),
    ("event.original: test", {"event": {"original": "test"}, "event.original": "other"}, "unverifiable"),
    ("event.original: test", {"event": {"original": None}, "event.original": "test"}, "unverifiable"),
    (r"user_agent.original: (*example\(* OR *sample*)", {"user_agent": {"original": "example("}}, "matched"),
])
def test_query_subset_propagates_unknowns(query, data, state):
    assert check_source_query({"query": query, **data})["state"] == state


def test_unlisted_match_stays_local(monkeypatch):
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "ollama_model", "glm-4.6")
    context, _ = incident_context("critical")
    source = {"query": f"message: {CANARY}", "message": CANARY, "event": {"original": CANARY}}
    context["events"][0].update(_source_alert_context(source))
    event = context["events"][0]
    assert event["source_check"]["matches"][0]["quote"] == CANARY
    assert event["source_alert"]["event.original"] == CANARY
    prompt = llm.render_full_prompt(context)
    assert CANARY not in prompt
    assert "unavailable_for_model" in prompt
