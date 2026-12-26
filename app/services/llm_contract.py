"""Validate SIEM model output before normalization or use as a recommendation."""

import json
import math
import re
from collections.abc import Iterable
from typing import NoReturn


class LLMResponseValidationError(ValueError):
    """The provider envelope or the model's response is malformed or conflicting."""


_ERROR = "Malformed or conflicting LLM response"
ZAI_EVIDENCE_SOURCE = "zai_evidence_v2"
_ZAI_VERDICTS = {"true_positive", "false_positive", "valid_action", "pending"}
_ZAI_FACT_KINDS = {"validation_rejected", "validation_accepted", "batch_committed", "batch_aborted"}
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
_DISRUPTIVE = {"isolate_host", "block_ip"}
_ACTIONS = _PASSIVE | _DISRUPTIVE | {"valid_action"}
_MODERN_KEYS = frozenset(LIST_KEYS) | {
    "verdict", "summary", "recommended_action", "category", "confidence_percent",
}
_LEGACY_REQUIRED = {"description", "category", "explanation", "confidence"}
_LEGACY_ALLOWED = _LEGACY_REQUIRED | {"recommended_action", "verdict"}


# Topics are questions for the analyst, not attack classes or permitted actions.
REVIEW_FOCI = {
    "routine_change": ("Плановые работы и изменения", "Сверить операцию с независимым регламентом, расписанием и журналом изменений."),
    "authentication": ("Аутентификация", "Сверить записи о попытках входа и зафиксированный исход с независимым журналом учётной записи."),
    "permissions": ("Права и учётные записи", "Проверить, зафиксировано ли изменение прав и кем оно подтверждено."),
    "network": ("Сетевое наблюдение", "Сверить источники, назначение и исход наблюдаемых соединений с сетевой телеметрией."),
    "endpoint": ("Событие на узле", "Сверить действие, его результат и принадлежность наблюдения защищаемому активу."),
    "data_validation": ("Валидация данных", "Сверить причины отказа проверки и результат принятия или отклонения записей."),
    "event_delivery": ("Доставка и повторы", "Сопоставить идентификаторы сообщений, повторы и зафиксированные подтверждения доставки."),
    "service_availability": ("Доступность сервиса", "Сверить журнал доступности, тайм-ауты и результат восстановления."),
    "undetermined": ("Недостаточно данных для выбора темы", "Сопоставить исходные события с независимыми источниками перед решением."),
}
_MAX_SELECTED_EVIDENCE = 3
EVIDENCE_MESSAGE_CHARS = 320
_MAX_VERDICT_REASON_CHARS = 400
_CAUSAL_CUE = re.compile(
    r"(?:\bиз[-‐‑–]за\b|\bпотому\s+что\b|\bпоскольку\b|\bпричина\s*:|\bbecause\b|\bdue\s+to\b|\breason\s*:)",
    re.IGNORECASE,
)


def source_cause_candidates(events: list[dict]) -> list[dict]:
    """Expose only literal bounded source claims. Choosing a claim is left to the model."""
    claims = []
    for event in events:
        for match in _CAUSAL_CUE.finditer(event["message"]):
            tail = event["message"][match.start():match.start() + 160]
            quote = re.split(r"[.!?;\n]", tail, maxsplit=1)[0].strip()
            if len(quote) < 8 or re.fullmatch(
                r"(?:причина\s*:|reason\s*:)\s*(?:неизвестна|не установлена|unknown|undetermined).*",
                quote, re.IGNORECASE,
            ):
                continue
            claim = {"event_id": event["event_id"], "quote": quote}
            if claim not in claims:
                claims.append(claim)
            if len(claims) == 6:
                return claims
    return claims


_OUTCOME_CLAUSE = re.compile(
    r"\b(?:отклон\w*|отказ\w*|не\s+(?:удал\w*|приня\w*|выполн\w*|"
    r"запуст\w*)|прерва\w*|отмен\w*|останов\w*|сбой|ошибк\w*|timeout|"
    r"fail\w*|reject\w*|denied|abort\w*|cancel\w*|stopp\w*)\b",
    re.IGNORECASE,
)
_CONTEXT_ONLY = re.compile(
    r"\b(?:критичност\w*|уровень|приоритет\w*|классификац\w*|возможно|"
    r"предполож\w*|гипотез\w*|черновик\w*|hypothes\w*|maybe|severity|priority)\b",
    re.IGNORECASE,
)
_EXPLICIT_CAUSE_FIELD = re.compile(r"^(?:причина|reason)\s*:", re.IGNORECASE)


def incident_source_cause(events: Iterable, severity_factors: dict | None) -> dict | None:
    """Return at most one literal source claim, not a verified root cause or a decision.

    Only the correlation trigger is eligible. For a historical single-event
    incident without an anchor, the single event is unambiguous. A background
    note, relative timing, a severity explanation or competing reported reasons
    never become the incident's cause.
    """
    anchor_id = (severity_factors or {}).get("formation_anchor_event_id")
    if type(anchor_id) is int:
        event = next((item for item in events if item.id == anchor_id), None)
    else:
        iterator = iter(events)
        event = next(iterator, None)
        if next(iterator, None) is not None:
            return None
    if event is None or not isinstance(event.raw_message, str):
        return None
    message = event.raw_message[:EVIDENCE_MESSAGE_CHARS]
    eligible = []
    for claim in source_cause_candidates([{"event_id": event.id, "message": message}]):
        prefix = message[:message.find(claim["quote"])]
        lead = re.split(r"[.!?;\n]", prefix)[-1]
        if _CONTEXT_ONLY.search(lead) or re.search(r"\b(?:не|not)\s*$", lead, re.IGNORECASE):
            continue
        if _EXPLICIT_CAUSE_FIELD.match(claim["quote"]) or _OUTCOME_CLAUSE.search(lead):
            eligible.append(claim)
    return eligible[0] if len(eligible) == 1 else None


def ollama_evidence_schema(event_ids: list[int], claims: list[dict] | None = None) -> dict:
    """Constrain the local generator. None of its fields grants operational authority."""
    if not event_ids or any(type(value) is not int or value < 1 for value in event_ids):
        _invalid()
    unique = sorted(set(event_ids))
    event_id = {"type": "integer", "enum": unique}
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["review_focus", "evidence_event_ids", "reported_cause"],
        "properties": {
            "review_focus": {"type": "string", "enum": list(REVIEW_FOCI)},
            "evidence_event_ids": {
                "type": "array", "minItems": 1,
                "maxItems": min(_MAX_SELECTED_EVIDENCE, len(unique)),
                "items": event_id,
            },
            "reported_cause": {"enum": [*claims, None]} if claims is not None else {"anyOf": [
                {"type": "object", "additionalProperties": False,
                 "required": ["event_id", "quote"],
                 "properties": {"event_id": event_id,
                                "quote": {"type": "string", "minLength": 8, "maxLength": 160}}},
                {"type": "null"},
            ]},
        },
    }


def parse_evidence_selection(
    content: str,
    event_ids: list[int],
    messages: dict[int, str] | None = None,
    *,
    indexed_causes: list[dict] | None = None,
    offered_facts: dict[int, str] | None = None,
) -> dict:
    """Verify one selection. Z.AI selects by 1-based index, never free text."""
    try:
        result = json.loads(content, object_pairs_hook=_unique_pairs,
                            parse_constant=_reject_json_constant)
    except (ValueError, TypeError, RecursionError):
        _invalid()
    keys = {"review_focus", "evidence_event_ids", "reported_cause"}
    optional = set()
    if offered_facts is not None:
        keys |= {"verdict", "fact_refs"}
        optional = {"verdict_reason"}  # короткое обоснование вердикта; может отсутствовать
    if not isinstance(result, dict) or not keys <= result.keys() <= keys | optional:
        _invalid()
    focus, chosen, cause = (result[key] for key in ("review_focus", "evidence_event_ids", "reported_cause"))
    if not isinstance(focus, str) or focus not in REVIEW_FOCI:
        _invalid()
    if not isinstance(chosen, list) or not 1 <= len(chosen) <= _MAX_SELECTED_EVIDENCE:
        _invalid()
    admitted = set(event_ids)
    if any(type(value) is not int or value not in admitted for value in chosen):
        _invalid()
    if len(set(chosen)) != len(chosen):
        _invalid()
    if cause is not None and indexed_causes is not None:
        if type(cause) is not int or not 1 <= cause <= len(indexed_causes):
            _invalid()
        cause = indexed_causes[cause - 1]
    if cause is not None:
        if not isinstance(cause, dict) or cause.keys() != {"event_id", "quote"}:
            _invalid()
        event_id, quote = cause["event_id"], cause["quote"]
        if type(event_id) is not int or event_id not in chosen or messages is None:
            _invalid()
        fragment = messages.get(event_id)
        if (not _is_text(quote) or not 8 <= len(quote) <= 160
                or not isinstance(fragment, str) or quote not in fragment or not _CAUSAL_CUE.search(quote)):
            _invalid()
    output = {"review_focus": focus, "evidence_event_ids": chosen, "reported_cause": cause}
    if offered_facts is not None:
        verdict, refs = result["verdict"], result["fact_refs"]
        if not isinstance(verdict, str) or verdict not in _ZAI_VERDICTS:
            _invalid()
        if not isinstance(refs, list) or len(refs) > len(chosen):
            _invalid()
        seen = set()
        for ref in refs:
            if not isinstance(ref, dict) or ref.keys() != {"event_id", "kind"}:
                _invalid()
            event_id, kind = ref["event_id"], ref["kind"]
            if (type(event_id) is not int or event_id not in chosen or event_id in seen
                    or not isinstance(kind, str) or kind not in _ZAI_FACT_KINDS
                    or offered_facts.get(event_id) != kind):
                _invalid()
            seen.add(event_id)
        output.update(verdict=verdict, fact_refs=refs)
        reason = result.get("verdict_reason")
        if reason is not None:
            # Только текст ограниченной длины: ни команд, ни структур от модели.
            if not _is_text(reason) or len(reason) > _MAX_VERDICT_REASON_CHARS:
                _invalid()
            output["verdict_reason"] = reason.strip()
    return output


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


def extract_zai_content(body: object, expected_model: str) -> str:
    """Require the requested model and one complete, text-only completion."""
    if not isinstance(body, dict) or body.get("model") != expected_model:
        _invalid()
    choices = body.get("choices")
    if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
        _invalid()
    choice = choices[0]
    message = choice.get("message")
    if (choice.get("finish_reason") != "stop" or not isinstance(message, dict)
            or message.get("role") != "assistant" or message.get("tool_calls")
            or message.get("function_call") or message.get("refusal")):
        _invalid()
    return extract_provider_content(body, openai=True)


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


# Полный разбор medium / high / critical — нормализация ответа прежних версий (§3.3.4).
# Схема не строгая: отсутствующие списки → [], нераспознанный вердикт → Pending,
# достоверность приводится к доле 0..1. Перечень действий разбор не отбрасывает:
# каждый код проверяет DVE (§3.4), исполнение — только оператором.
_FULL_VERDICTS = {
    "true positive": "True Positive", "tp": "True Positive",
    "false positive": "False Positive", "fp": "False Positive",
    "pending": "Pending",
}


_LONE_SURROGATES = re.compile(r"[\ud800-\udfff]")


def _safe_text(value: object) -> str:
    # NUL и одиночные суррогаты PostgreSQL JSONB не принимает
    return _LONE_SURROGATES.sub("\ufffd", str(value).replace("\x00", ""))


def _full_confidence(result: dict) -> float | None:
    """confidence_percent — проценты, устаревший confidence — доля; вне шкалы обрезается."""
    percent = result.get("confidence_percent")
    if isinstance(percent, (int, float)) and not isinstance(percent, bool):
        return round(min(max(float(percent), 0.0), 100.0) / 100.0, 2)
    old = result.get("confidence")
    if isinstance(old, (int, float)) and not isinstance(old, bool):
        value = float(old)
        if value > 1.0:
            value /= 100.0
        return round(min(max(value, 0.0), 1.0), 2)
    return None


def _full_list(raw: object) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [item for item in (_safe_text(element) for element in raw) if item.strip()]


def parse_full_analysis(content: str) -> dict:
    """Read one complete JSON object of the full analysis and normalize it for the card."""
    try:
        result = json.loads(
            content, object_pairs_hook=_unique_pairs, parse_constant=_reject_json_constant,
        )
    except (ValueError, TypeError, RecursionError):
        raise LLMResponseValidationError(_ERROR) from None
    if not isinstance(result, dict):
        _invalid()

    verdict = _FULL_VERDICTS.get(str(result.get("verdict") or "").strip().casefold(), "Pending")
    summary = _safe_text(result["summary"]) if isinstance(result.get("summary"), str) else ""
    # старый формат: описанием служит description, если summary нет
    description = result.get("description")
    description = summary or (_safe_text(description) if isinstance(description, str) else "")
    category = result.get("category")
    category = _safe_text(category).strip() or None if isinstance(category, str) else None
    explanation = result.get("explanation")
    explanation = _safe_text(explanation) if isinstance(explanation, str) else ""
    action = result.get("recommended_action")
    lists = {key: _full_list(result.get(key)) for key in LIST_KEYS}
    return {
        "verdict": verdict,
        "summary": summary,
        "description": description,
        "attack_type": category,
        "confidence": _full_confidence(result),
        "explanation": explanation or (f"Вердикт: {verdict}. {summary}".strip() if summary else ""),
        # перечень не валидируется — недопустимые коды подменяет DVE (§3.4)
        "recommended_action": _safe_text(action).strip() or "monitor" if isinstance(action, str) else "monitor",
        **lists,
    }
