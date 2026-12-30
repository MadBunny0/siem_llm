"""Тесты модуля интеллектуального анализа (app/services/llm.py).

Сетевые вызовы Ollama подменяются фейковым httpx.AsyncClient —
запущенный Ollama для тестов не требуется. Асинхронные функции
запускаются через asyncio.run внутри синхронных тестов
(pytest-asyncio в зависимостях проекта отсутствует).

Проверяются новый формат ответа модели (verdict/summary/списковые поля,
см. SYSTEM_PROMPT), нормализация вердикта и confidence_percent,
а также обратная совместимость со старым форматом
(description/category/explanation/confidence/recommended_action).
"""

import asyncio
import json

import pytest

from app.config import settings


class FakeResponse:
    """Фейковый ответ httpx с методами raise_for_status() и json()."""

    def __init__(self, body):
        self._body = body

    def raise_for_status(self):
        return None

    def json(self):
        return self._body


def make_fake_client(body):
    """Фабрика фейкового httpx.AsyncClient с фиксированным ответом OpenAI.

    Возвращаемый класс записывает выполненные запросы (url, payload)
    и аргументы конструктора — тесты проверяют формат обращения к API.
    Каждый вызов фабрики создаёт новый класс, поэтому записи не
    пересекаются между тестами.
    """

    class FakeAsyncClient:
        requests = []     # список {"url": ..., "payload": ...}
        init_kwargs = []  # аргументы конструктора (например timeout)

        def __init__(self, **kwargs):
            FakeAsyncClient.init_kwargs.append(kwargs)

        async def post(self, url, json=None):
            FakeAsyncClient.requests.append({"url": url, "payload": json})
            return FakeResponse(body)

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

    return FakeAsyncClient


# Все ключи нормализованного результата (новый формат, всё на верхнем уровне)
NORMALIZED_KEYS = {
    "verdict",
    "summary",
    "description",
    "attack_type",
    "confidence",
    "explanation",
    "recommended_action",
    "command_explanation",
    "suspicious_fragments",
    "possible_legitimate_indicators",
    "affected_entities",
    "missing_data",
    "process_tree",
    "recommendations",
}


def run_analyze(monkeypatch, llm_result):
    """Запуск analyze_incident с фейковым ответом OpenAI (llm_result → content)."""
    from app.services import llm

    monkeypatch.setattr(settings, "llm_provider", "openai")
    body = {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(llm_result, ensure_ascii=False)}}]}
    monkeypatch.setattr(llm.httpx, "AsyncClient", make_fake_client(body))
    return asyncio.run(llm.analyze_incident({"id": 1, "title": "тест"}))


def test_render_full_prompt_contains_system_and_user(monkeypatch):
    from app.services import llm

    monkeypatch.setattr(settings, "llm_provider", "ollama")
    prompt = llm.render_full_prompt({"events": [{"id": 7, "event_type": "change", "message": "Событие"}]})
    system, user = prompt.split("[USER]\n", 1)
    assert system.startswith("[SYSTEM]")
    assert "Верни только JSON" in system
    assert "reported_cause" in system
    assert "True Positive" not in system
    raw = json.loads(user.split("\n", 1)[1])
    assert raw["events"] == [{"event_id": 7, "event_type": "change", "message": "Событие"}]


def test_render_full_prompt_embeds_context(monkeypatch):
    from app.services.llm import render_full_prompt

    monkeypatch.setattr(settings, "llm_provider", "openai")
    context = {"incident_id": 42, "title": "Синтетическое событие"}
    prompt = render_full_prompt(context)
    assert "incident_id" in prompt
    assert "42" in prompt
    assert "Синтетическое событие" in prompt


def modern_result(**changes):
    from app.services.llm import LIST_KEYS

    return {
        "verdict": "Pending", "summary": "Результат не подтверждён.",
        "category": "monitor", "confidence_percent": 85,
        "recommended_action": "monitor", **{key: [] for key in LIST_KEYS}, **changes,
    }


def legacy_result(**changes):
    return {
        "description": "Синтетическое событие", "category": "monitor",
        "explanation": "Требуется проверка", "confidence": 0.7, **changes,
    }


def test_analyze_incident_new_format(monkeypatch):
    """Новый формат ответа модели: verdict/summary/списки/category/confidence_percent.

    description дублирует summary, confidence — проценты в шкале 0..1,
    explanation генерируется из вердикта при отсутствии в ответе.
    """
    from app.services import llm

    llm_result = {
        "verdict": "True Positive",
        "summary": "Учётная запись admin выполнила перебор паролей на хосте web-01",
        "command_explanation": [
            "Синтетический датчик сообщил об отказе входа."
        ],
        "suspicious_fragments": [],
        "possible_legitimate_indicators": [],
        "affected_entities": [],
        "missing_data": [],
        "process_tree": ["test-agent -> auth-service"],
        "recommendations": ["Заблокировать IP 192.0.2.5 на межсетевом экране"],
        "recommended_action": "block_ip, isolate_host",
        "category": "brute_force",
        "confidence_percent": 85,
    }

    result = run_analyze(monkeypatch, llm_result)

    assert set(result) == NORMALIZED_KEYS  # все ключи нормализованного результата
    assert result["verdict"] == "True Positive"
    assert result["summary"] == llm_result["summary"]
    assert result["description"] == llm_result["summary"]  # summary → description
    assert result["attack_type"] == "brute_force"
    assert result["confidence"] == 0.85  # 85 процентов → 0.85 в шкале 0..1
    assert "Вердикт" in result["explanation"]  # сгенерирован из вердикта
    assert result["recommended_action"] == "block_ip, isolate_host"  # строка совместимых кодов не меняется
    assert result["process_tree"] == ["test-agent -> auth-service"]
    assert result["command_explanation"] == [llm_result["command_explanation"][0]]
    assert result["recommendations"] == ["Заблокировать IP 192.0.2.5 на межсетевом экране"]
    # обязательные пустые списки сохраняются
    assert result["suspicious_fragments"] == []
    assert result["possible_legitimate_indicators"] == []
    assert result["affected_entities"] == []
    assert result["missing_data"] == []


@pytest.mark.parametrize(("raw", "canonical"), [
    ("true positive", "True Positive"), ("tp", "True Positive"),
    ("fp", "False Positive"), ("False Positive", "False Positive"), ("pending", "Pending"),
])
def test_analyze_incident_verdict_normalization(monkeypatch, raw, canonical):
    """Исторические сокращения сохраняются только в полном старом формате."""
    assert run_analyze(monkeypatch, legacy_result(verdict=raw))["verdict"] == canonical


@pytest.mark.parametrize(("value", "verdict", "confidence"), [
    (modern_result(verdict="unknown"), "Pending", 0.85),
    (modern_result(verdict="tp"), "True Positive", 0.85),
    ({"verdict": "Pending"}, "Pending", None),
    (modern_result(confidence_percent=150), "Pending", 1.0),
    (modern_result(confidence_percent=-1), "Pending", 0.0),
    ({"category": "monitor", "confidence": 0.7}, "Pending", 0.7),
    ({"category": "monitor"}, "Pending", None),
    ({}, "Pending", None),
])
def test_analyze_incident_normalizes_verdict_and_confidence(monkeypatch, value, verdict, confidence):
    """Полный разбор прежних версий: нераспознанный вердикт → Pending, достоверность
    приводится к шкале 0..1, отсутствующие поля заполняются. Разбор не отбрасывается."""
    result = run_analyze(monkeypatch, value)

    assert set(result) == NORMALIZED_KEYS
    assert result["verdict"] == verdict
    assert result["confidence"] == confidence
    assert result["recommended_action"] == "monitor"
    assert result["command_explanation"] == []


@pytest.mark.parametrize("content", [
    "", "{", "[]", "null", '{"verdict":"Pending","verdict":"True Positive"}',
])
def test_analyze_incident_rejects_broken_json(monkeypatch, content):
    """Оборванный или неоднозначный JSON — единственное, что разбор не восстанавливает."""
    from app.services import llm

    monkeypatch.setattr(settings, "llm_provider", "openai")
    body = {"choices": [{"finish_reason": "stop", "message": {"content": content}}]}
    monkeypatch.setattr(llm.httpx, "AsyncClient", make_fake_client(body))

    with pytest.raises(llm.LLMResponseValidationError):
        asyncio.run(llm.analyze_incident({"id": 1, "title": "тест"}))


def test_analyze_incident_legacy_format(monkeypatch):
    """Обратная совместимость: старый формат ответа (description/category/
    explanation/confidence/recommended_action) принимается без ошибки."""
    from app.services import llm

    llm_result = {
        "description": "Обнаружен подбор пароля",
        "category": "brute_force",
        "confidence": 0.9,
        "explanation": "Серия неудачных попыток входа",
        # verdict и recommended_action не заданы
    }

    result = run_analyze(monkeypatch, llm_result)

    assert result["verdict"] == "Pending"  # вердикта нет → Pending
    assert result["summary"] == ""
    assert result["description"] == "Обнаружен подбор пароля"  # из старого формата
    assert result["attack_type"] == "brute_force"
    assert result["confidence"] == 0.9
    # explanation сохраняется из ответа, а не генерируется из вердикта
    assert result["explanation"] == "Серия неудачных попыток входа"
    assert result["recommended_action"] == "monitor"  # значение по умолчанию
    assert result["command_explanation"] == []  # списковые поля нового формата пусты


def test_analyze_incident_legacy_disruptive_action_without_verdict_goes_to_dve(monkeypatch):
    """Старый ответ с ограничительным действием без вердикта не отбрасывается:
    вердикт Pending, действие передаётся DVE, запуск — только оператором."""
    llm_result = {
        "description": "Обнаружено вредоносное ПО",
        "category": "malware",
        "confidence": 0.7,
        "explanation": "Признаки вредоносной активности",
        "recommended_action": "isolate_host",
    }

    result = run_analyze(monkeypatch, llm_result)

    assert result["verdict"] == "Pending"
    assert result["recommended_action"] == "isolate_host"


def test_analyze_incident_request_format(monkeypatch):
    """Ollama receives the strict schema and cannot alter the server's quote."""
    from app.services import llm
    event = {"event_id": 5, "id": 5, "event_type": "change", "message": "Synthetic routine change"}
    compact = {"review_focus": "routine_change", "evidence_event_ids": [5], "reported_cause": None}
    body = {"done": True, "done_reason": "stop", "message": {"content": json.dumps(compact)}}
    fake_client_cls = make_fake_client(body)
    monkeypatch.setattr(settings, "llm_provider", "ollama")
    monkeypatch.setattr(llm.httpx, "AsyncClient", fake_client_cls)
    result = asyncio.run(llm.analyze_incident({"id": 5, "title": "Synthetic", "events": [event]}))
    (request,) = fake_client_cls.requests
    assert request["url"] == f"{settings.ollama_url.rstrip('/')}/api/chat"
    payload = request["payload"]
    assert payload["model"] == settings.ollama_model
    assert payload["stream"] is False
    assert set(payload["format"]["required"]) == set(compact)
    assert payload["format"]["additionalProperties"] is False
    assert [item["role"] for item in payload["messages"]] == ["system", "user"]
    assert event["message"] in payload["messages"][1]["content"]
    assert payload["options"]["num_ctx"] == settings.ollama_num_ctx
    assert payload["keep_alive"] == settings.ollama_keep_alive
    assert result["verdict"] == "Pending"
    assert result["assessment"]["source"] == "ollama_evidence_v1"
    assert result["assessment"]["model_output"] == compact
    assert result["assessment"]["evidence"] == [
        {"event_id": 5, "event_type": event["event_type"], "message": event["message"]},
    ]


def test_analyze_incident_empty_content_raises(monkeypatch):
    """Пустой content в ответе Ollama приводит к ValueError."""
    from app.services import llm

    monkeypatch.setattr(
        llm.httpx, "AsyncClient", make_fake_client({"message": {"content": ""}})
    )

    with pytest.raises(llm.LLMResponseValidationError):
        asyncio.run(llm.analyze_incident({"id": 3, "events": [{"event_id": 5, "id": 5, "event_type": "change", "message": "Synthetic"}]}))


def test_analyze_incident_non_object_json_raises(monkeypatch):
    """Если content — корректный JSON, но не объект (например массив) — ValueError."""
    from app.services import llm

    body = {"message": {"content": json.dumps([1, 2, 3])}}
    monkeypatch.setattr(llm.httpx, "AsyncClient", make_fake_client(body))

    with pytest.raises(llm.LLMResponseValidationError):
        asyncio.run(llm.analyze_incident({"id": 4, "events": [{"event_id": 5, "id": 5, "event_type": "change", "message": "Synthetic"}]}))


def test_full_ollama_prompt_keeps_source_alert_separate(monkeypatch):
    from app.services import llm
    from app.services.auto_analysis import _source_alert_context

    monkeypatch.setattr(settings, "llm_provider", "ollama")
    alert = {
        "query": "http.response.status_code: 415",
        "message": "HTTP request returned 415",
        "note": "Check why the request was rejected.",
        "title": "HTTP alert",
        "risk_score": 47,
        "severity": "medium",
        "manager": {"name": "stand"},
    }
    event = {**_source_alert_context(alert), "ecs": {"full_log": alert["message"]}}
    context = {"risk_score": 76, "severity": "high", "events": [event]}

    system, user = llm._split_full_prompt(llm.render_full_prompt(context))
    delivered = json.loads(user.removeprefix(llm.USER_PROMPT_PREFIX))

    assert delivered["risk_score"] == 76
    assert delivered["severity"] == "high"
    [delivered_event] = delivered["events"]
    assert delivered_event["source_alert"] == {key: value for key, value in alert.items() if key != "manager"}
    assert delivered_event["raw_event"] == alert
    assert delivered_event["source_check"]["state"] == "unverifiable"
    assert "source_alert.query" in system
    assert "ecs" in event
    assert _source_alert_context({"message": "ordinary Wazuh alert"}) == {}


def test_full_ollama_prompt_marks_raw_events_over_the_shared_budget(monkeypatch):
    from app.services import llm
    from app.services.auto_analysis import _source_alert_context

    monkeypatch.setattr(settings, "llm_provider", "ollama")
    raw = {"query": "message:test", "message": "test", "large": "x" * 13_000}
    event = {**_source_alert_context(raw), "ecs": {"full_log": "fallback"}}
    _, user = llm._split_full_prompt(
        llm.render_full_prompt({"severity": "medium", "events": [event, event]}),
    )
    first, second = json.loads(user.removeprefix(llm.USER_PROMPT_PREFIX))["events"]

    assert first["raw_event"] == raw
    assert second["raw_event_omitted"] is True
    assert "raw_event" not in second
    assert second["source_alert"]["query"] == raw["query"]
    assert second["ecs"] == {"full_log": "fallback"}


@pytest.mark.parametrize(("provider", "severity"), [
    ("ollama", "low"), ("openai", "medium"),
])
def test_replay_does_not_expand_evidence_selection_or_external_prompt(monkeypatch, provider, severity):
    from app.services import llm
    from app.services.auto_analysis import _source_alert_context

    monkeypatch.setattr(settings, "llm_provider", provider)
    monkeypatch.setattr(settings, "ollama_model", "qwen3")
    event = {"id": 7, "event_type": "change", "message": "observed message", "ecs": {"rule": {}}}
    raw = {"query": "message:synthetic", "message": "synthetic"}
    context = {"severity": severity, "events": [event]}
    replay_context = {**context, "events": [{**event, **_source_alert_context(raw)}]}

    assert llm.render_full_prompt(replay_context) == llm.render_full_prompt(context)
