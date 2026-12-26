"""Hermetic coverage of the model boundary and both chat envelopes."""

import asyncio
import json

import pytest

from app.services import llm
from app.services.llm import LLMResponseValidationError
from app.services.llm_contract import extract_provider_content, parse_full_analysis, parse_model_output


def modern(**changes):
    return {
        "verdict": "Pending",
        "summary": "Один синтетический алерт; результата не наблюдали.",
        "category": "monitor",
        "confidence_percent": 78,
        "recommended_action": "monitor",
        **{key: [] for key in llm.LIST_KEYS},
        **changes,
    }


def legacy(**changes):
    return {
        "description": "Синтетическое наблюдение.",
        "category": "network_scan",
        "explanation": "Подтверждения результата нет.",
        "confidence": 0.6,
        **changes,
    }


def parse(value):
    return parse_model_output(json.dumps(value))


def test_modern_result_is_normalized_only_after_validation():
    result = parse(modern(
        summary="Проверка данных", affected_entities=["192.0.2.1"],
        recommended_action="monitor, collect_evidence",
    ))
    assert result == {
        "verdict": "Pending", "summary": "Проверка данных", "description": "Проверка данных",
        "attack_type": "monitor", "explanation": "Вердикт: Pending. Проверка данных",
        "confidence": 0.78, "recommended_action": "monitor, collect_evidence",
        **{key: [] for key in llm.LIST_KEYS}, "affected_entities": ["192.0.2.1"],
    }


@pytest.mark.parametrize(("verdict", "action"), [
    ("False Positive", "valid_action"),
    ("True Positive", "isolate_host"),
    ("True Positive", "collect_evidence,block_ip"),
    ("Pending", "collect_evidence"),
    ("False Positive", "monitor"),
])
def test_permitted_verdict_action_pairs(verdict, action):
    assert parse(modern(verdict=verdict, recommended_action=action))["recommended_action"] == action


@pytest.mark.parametrize(("verdict", "action"), [
    ("Pending", "valid_action"), ("Pending", "block_ip"),
    ("Pending", "monitor,isolate_host"), ("False Positive", "disable_account"),
    ("True Positive", "valid_action"), ("False Positive", "valid_action,monitor"),
    ("True Positive", "disable_account"), ("True Positive", "terminate_vpn"), ("Pending", ""),
    ("Pending", "monitor,"), ("Pending", "monitor,,collect_evidence"),
    ("Pending", "monitor, monitor"), ("Pending", ["monitor"]),
    ("Pending", "MONITOR"), ("Pending", None),
])
def test_conflicting_or_unsupported_actions_are_not_coerced(verdict, action):
    with pytest.raises(LLMResponseValidationError):
        parse(modern(verdict=verdict, recommended_action=action))


@pytest.mark.parametrize("changes", [
    {"severity": "high"}, {"summary": " "}, {"summary": 17}, {"summary": "x\x00y"},
    {"verdict": "unknown"}, {"verdict": []}, {"verdict": "tp"},
    {"category": "web_filter"}, {"category": None},
    {"confidence_percent": True}, {"confidence_percent": 0.42},
    {"confidence_percent": 78.0}, {"confidence_percent": 101},
    {"confidence_percent": -1}, {"confidence_percent": "78"},
    {"confidence_percent": float("inf")}, {"confidence_percent": float("nan")},
    {"recommendations": None}, {"recommendations": "Проверить"},
    {"recommendations": [42]}, {"recommendations": [""]},
    {"affected_entities": [{"src_ip": "192.0.2.10"}]},
    {"process_tree": ["\ud800"]},
])
def test_rejects_malformed_modern_values(changes):
    with pytest.raises(LLMResponseValidationError):
        parse(modern(**changes))


@pytest.mark.parametrize("key", list(modern()))
def test_every_modern_key_is_required(key):
    value = modern()
    del value[key]
    with pytest.raises(LLMResponseValidationError):
        parse(value)


@pytest.mark.parametrize("raw", [
    "", "{}", "[]", "null", '{"verdict":"Pending",',
    '{"verdict":"Pending","verdict":"True Positive"}',
    '{"x":{"note":0,"note":1}}', " ".join(("{}", "{}")),
    '{"confidence":1e9999}', "`json {} `",
])
def test_parser_never_exposes_untrusted_payload_in_errors(raw):
    with pytest.raises(LLMResponseValidationError, match="^Malformed or conflicting LLM response$"):
        parse_model_output(raw)


def test_duplicate_of_required_field_in_otherwise_valid_object_is_rejected():
    raw = json.dumps(modern())[:-1] + ', "verdict":"Pending"}'
    with pytest.raises(LLMResponseValidationError):
        parse_model_output(raw)


@pytest.mark.parametrize(("raw_confidence", "normalized"), [(0, 0), (0.75, 0.75), (94, 0.94), (100, 1)])
def test_complete_legacy_without_verdict_or_action_is_passive(raw_confidence, normalized):
    result = parse(legacy(confidence=raw_confidence))
    assert result["verdict"] == "Pending"
    assert result["summary"] == ""
    assert result["description"] == "Синтетическое наблюдение."
    assert result["confidence"] == normalized
    assert result["recommended_action"] == "monitor"
    assert all(result[key] == [] for key in llm.LIST_KEYS)


def test_legacy_without_verdict_may_recommend_evidence_collection():
    result = parse(legacy(recommended_action="collect_evidence"))
    assert result["verdict"] == "Pending"
    assert result["recommended_action"] == "collect_evidence"


@pytest.mark.parametrize(("legacy_verdict", "verdict", "action"), [
    ("FP", "False Positive", "valid_action"),
    ("TP", "True Positive", "block_ip"),
    ("true positive", "True Positive", "collect_evidence"),
])
def test_explicit_legacy_verdict_is_preserved_if_action_is_consistent(legacy_verdict, verdict, action):
    result = parse(legacy(verdict=legacy_verdict, recommended_action=action))
    assert result["verdict"] == verdict
    assert result["recommended_action"] == action


@pytest.mark.parametrize("value", [
    {"description": "partial"}, legacy(summary="unexpected"), legacy(explanation=[]),
    legacy(confidence=True), legacy(confidence=-0.25), legacy(confidence=500),
    legacy(confidence=float("inf")), legacy(recommended_action=None),
    legacy(recommended_action="isolate_host"), legacy(recommended_action="valid_action"),
    legacy(verdict=None), legacy(verdict="unknown"), legacy(verdict="fp", recommended_action="block_ip"),
])
def test_partial_or_ambiguous_legacy_is_not_repaired(value):
    with pytest.raises(LLMResponseValidationError):
        parse(value)


@pytest.mark.parametrize(("openai", "body"), [
    (True, []), (True, {}), (True, {"choices": []}), (True, {"choices": [None]}),
    (True, {"choices": [{"message": []}]}), (True, {"choices": [{"message": {"content": []}}]}),
    (True, {"choices": [{"finish_reason": "length", "message": {"content": "{}"}}]}),
    (True, {"choices": [{"finish_reason": "content_filter", "message": {"content": "{}"}}]}),
    (False, None), (False, {"message": []}), (False, {"message": {"content": None}}),
    (False, {"message": {"content": " "}}), (False, {"message": {"content": {}}}),
    (False, {"done": False, "message": {"content": "{}"}}),
    (False, {"done_reason": "length", "message": {"content": "{}"}}),
])
def test_provider_envelopes_reject_missing_invalid_or_truncated_content(openai, body):
    with pytest.raises(LLMResponseValidationError):
        extract_provider_content(body, openai=openai)


@pytest.mark.parametrize("provider", ["openai"])
@pytest.mark.parametrize("invalid", [False, True])
def test_chat_requests_preserve_transport_and_validate_both_provider_shapes(monkeypatch, provider, invalid):
    calls = []
    content = json.dumps(modern())
    if invalid:
        # оборванный JSON — единственное, что полный разбор не восстанавливает
        content = content[:-1]

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            message = {"message": {"content": content}}
            if provider == "openai":
                return {"choices": [{"finish_reason": "stop", **message}]}
            return {"done": True, "done_reason": "stop", **message}

    class FakeClient:
        def __init__(self, *, timeout):
            assert timeout == 300

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def post(self, url, **kwargs):
            calls.append((url, kwargs))
            return FakeResponse()

    monkeypatch.setattr(llm.httpx, "AsyncClient", FakeClient)
    monkeypatch.setattr(llm.settings, "llm_provider", provider)
    monkeypatch.setattr(llm.settings, "ollama_url", "http://synthetic.invalid/")
    monkeypatch.setattr(llm.settings, "ollama_model", "synthetic-model")
    monkeypatch.setattr(llm.settings, "llm_api_key", "synthetic-test-value")
    context = {"id": 13, "events": []}
    if invalid:
        with pytest.raises(LLMResponseValidationError):
            asyncio.run(llm.analyze_incident(context))
    else:
        assert asyncio.run(llm.analyze_incident(context))["verdict"] == "Pending"

    (url, args), = calls
    system, user = llm._split_full_prompt(llm.render_full_prompt(context))
    assert args["json"]["messages"] == [{"role": "system", "content": system},
                                        {"role": "user", "content": user}]
    assert args["json"]["model"] == "synthetic-model"
    assert args["json"]["stream"] is False
    assert url == "http://synthetic.invalid/chat/completions"
    assert args["headers"] == {"Authorization": "Bearer synthetic-test-value"}
    assert args["json"]["thinking"] == {"type": "disabled"}
    assert args["json"]["max_tokens"] == llm.settings.ollama_num_predict
    assert args["json"]["temperature"] == llm.settings.ollama_temperature
    assert "format" not in args["json"]


def test_full_analysis_keeps_the_answer_for_dve_to_check():
    """Полный разбор прежних версий: «Pending + block_ip» не отбрасывает весь ответ —
    каждое действие проверяет DVE, исполнение остаётся за оператором."""
    result = parse_full_analysis(json.dumps(modern(
        verdict="Pending", recommended_action="monitor, collect_evidence, block_ip",
        command_explanation=["Событие 1: `Failed password` — отказ пароля при входе."],
    )))
    assert result["verdict"] == "Pending"
    assert result["recommended_action"] == "monitor, collect_evidence, block_ip"
    assert result["command_explanation"] == ["Событие 1: `Failed password` — отказ пароля при входе."]


def test_full_analysis_fills_missing_fields_and_normalizes_values():
    result = parse_full_analysis(json.dumps({
        "verdict": "True Positive", "summary": "Подбор пароля root.", "category": " sql_injection ",
        "confidence_percent": 85, "recommended_action": None,
        "suspicious_fragments": "не список", "affected_entities": ["192.0.2.10", 22, " "],
    }))
    assert result == {
        "verdict": "True Positive", "summary": "Подбор пароля root.", "description": "Подбор пароля root.",
        "attack_type": "sql_injection", "confidence": 0.85, "recommended_action": "monitor",
        "explanation": "Вердикт: True Positive. Подбор пароля root.",
        **{key: [] for key in llm.LIST_KEYS}, "affected_entities": ["192.0.2.10", "22"],
    }


@pytest.mark.parametrize(("changes", "field", "expected"), [
    ({"verdict": "unknown"}, "verdict", "Pending"),
    ({"verdict": "tp"}, "verdict", "True Positive"),
    ({"verdict": None}, "verdict", "Pending"),
    ({"confidence_percent": None, "confidence": 0.6}, "confidence", 0.6),
    ({"confidence_percent": None, "confidence": 60}, "confidence", 0.6),
    ({"confidence_percent": 150}, "confidence", 1.0),
    ({"confidence_percent": "85%"}, "confidence", None),
    ({"confidence_percent": True}, "confidence", None),
    ({"category": ["brute_force"]}, "attack_type", None),
    ({"category": " "}, "attack_type", None),
    ({"recommended_action": "  "}, "recommended_action", "monitor"),
    ({"summary": "a\x00b\ud800c"}, "summary", "ab\ufffdc"),
])
def test_full_analysis_normalizes_each_field(changes, field, expected):
    assert parse_full_analysis(json.dumps(modern(**changes)))[field] == expected


@pytest.mark.parametrize("raw", [
    "", "[]", "null", '{"verdict":"Pending",',
    '{"verdict":"Pending","verdict":"True Positive"}', '{"x":{"note":0,"note":1}}',
    " ".join(("{}", "{}")), '{"confidence":NaN}', "`json {} `",
])
def test_full_analysis_still_rejects_broken_json_without_echoing_it(raw):
    with pytest.raises(LLMResponseValidationError, match="^Malformed or conflicting LLM response$"):
        parse_full_analysis(raw)
