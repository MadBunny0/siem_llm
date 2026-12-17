"""Validate SIEM model output before normalization or use as a recommendation."""

import json
import math
from typing import NoReturn


class LLMResponseValidationError(ValueError):
    """The provider envelope or the model's response is malformed or conflicting."""


_ERROR = "Malformed or conflicting LLM response"
LIST_KEYS = (
    "command_explanation",
    "suspicious_fragments",
    "possible_legitimate_indicators",
    "affected_entities",
    "missing_data",
    "process_tree",
    "recommendations",
)
_VERDICTS = {"True Positive", "False Positive", "Pending"}
_LEGACY_VERDICTS = {**{label.casefold(): label for label in _VERDICTS},
                    "tp": "True Positive", "fp": "False Positive"}
_CATEGORIES = {
    "network_scan", "brute_force", "credential_attack", "privilege_escalation",
    "malware", "data_exfiltration", "monitor",
}
_PASSIVE = {"monitor", "collect_evidence"}
_DISRUPTIVE = {"isolate_host", "block_ip", "disable_account"}
_ACTIONS = _PASSIVE | _DISRUPTIVE | {"valid_action"}
_MODERN_KEYS = frozenset(LIST_KEYS) | {
    "verdict", "summary", "recommended_action", "category", "confidence_percent",
}
_LEGACY_REQUIRED = {"description", "category", "explanation", "confidence"}
_LEGACY_ALLOWED = _LEGACY_REQUIRED | {"recommended_action", "verdict"}


def _invalid() -> NoReturn:
    # Never include model output, malformed keys or provider-provided values.
    raise LLMResponseValidationError(_ERROR)


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            _invalid()
        result[key] = value
    return result


def _reject_json_constant(_: str) -> NoReturn:
    _invalid()


def _is_text(value: object) -> bool:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def extract_provider_content(body: object, *, openai: bool) -> str:
    """Extract native chat content without coercing types or accepting truncation."""
    if not isinstance(body, dict):
        _invalid()
    if openai:
        choices = body.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            _invalid()
        choice = choices[0]
        if choice.get("finish_reason") not in (None, "stop"):
            _invalid()
        message = choice.get("message")
    else:
        if "done" in body and body["done"] is not True:
            _invalid()
        if body.get("done_reason") not in (None, "stop"):
            _invalid()
        message = body.get("message")
    if not isinstance(message, dict):
        _invalid()
    content = message.get("content")
    if not _is_text(content):
        _invalid()
    return content


def _validated_action(raw: object, verdict: str) -> str:
    if not isinstance(raw, str):
        _invalid()
    actions = [part.strip() for part in raw.split(",")]
    codes = set(actions)
    if len(codes) != len(actions) or not codes <= _ACTIONS:
        _invalid()
    if "valid_action" in codes and (verdict != "False Positive" or len(codes) != 1):
        _invalid()
    if codes & _DISRUPTIVE and verdict != "True Positive":
        _invalid()
    return raw


def parse_model_output(content: str) -> dict:
    """Read exactly one complete, unambiguous modern or historical response."""
    try:
        result = json.loads(
            content, object_pairs_hook=_unique_pairs, parse_constant=_reject_json_constant,
        )
    except (ValueError, TypeError, RecursionError):
        raise LLMResponseValidationError(_ERROR) from None

    if not isinstance(result, dict):
        _invalid()
    keys = result.keys()
    category = result.get("category")
    if not isinstance(category, str) or category not in _CATEGORIES:
        _invalid()

    if keys == _MODERN_KEYS:
        verdict = result["verdict"]
        summary = result["summary"]
        percent = result["confidence_percent"]
        if not isinstance(verdict, str) or verdict not in _VERDICTS or not _is_text(summary):
            _invalid()
        if type(percent) is not int or not 0 <= percent <= 100:
            _invalid()
        for key in LIST_KEYS:
            items = result[key]
            if not isinstance(items, list) or not all(_is_text(item) for item in items):
                _invalid()
        description = summary
        explanation = f"Вердикт: {verdict}. {summary}"
        confidence = percent / 100
        raw_action = result["recommended_action"]
        lists = {key: result[key] for key in LIST_KEYS}
    elif _LEGACY_REQUIRED <= keys <= _LEGACY_ALLOWED:
        if "verdict" in result:
            raw_verdict = result["verdict"]
            if not isinstance(raw_verdict, str):
                _invalid()
            verdict = _LEGACY_VERDICTS.get(raw_verdict.strip().casefold())
            if verdict is None:
                _invalid()
        else:
            verdict = "Pending"
        summary = ""
        description = result["description"]
        explanation = result["explanation"]
        number = result["confidence"]
        if not _is_text(description) or not _is_text(explanation):
            _invalid()
        if type(number) not in (int, float) or not 0 <= number <= 100 or not math.isfinite(number):
            _invalid()
        fraction = float(number)
        confidence = round(fraction / 100 if fraction > 1 else fraction, 2)
        raw_action = result.get("recommended_action", "monitor")
        lists = {key: [] for key in LIST_KEYS}
    else:
        _invalid()

    return {
        "verdict": verdict,
        "summary": summary,
        "description": description,
        "attack_type": category,
        "confidence": confidence,
        "explanation": explanation,
        "recommended_action": _validated_action(raw_action, verdict),
        **lists,
    }
