"""Verify and reconcile the fixed Linux profile of a frozen response attempt."""

import json
import os
import re
import stat
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Incident, ResponseAction
from app.services.audit import audit
from app.services.response_plans import PlanUnavailable
from app.services.wazuh_api import LINUX_TRIAGE_PLATFORMS, WazuhAPIError, WazuhClient, manager_identity

PROFILE = "linux_system_metadata_v1"
FILE_REPORT_SOURCE = "read_only_mount_v1"
SIGNED_REPORT_SOURCE = "https_hmac_v1"
COMMAND = "!siem-triage-linux.py"
MAX_REPORT_BYTES = 16 * 1024
REPORT_WINDOW = timedelta(seconds=120)
CLOCK_TOLERANCE = timedelta(seconds=30)
EVENT_WINDOW = timedelta(minutes=30)

_NONCE = re.compile(r"[0-9a-f]{32}", re.ASCII)
_AGENT_ID = re.compile(r"[0-9]{3,8}", re.ASCII)
_RFC3339_UTC = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:Z|\+00:00)", re.ASCII)
_LABELS = {
    "os_summary": "Версия дистрибутива и ядра Linux",
    "event_channels": "Метаданные системного журнала",
    "event_metadata": "ID, время, источник и приоритет выбранных событий",
    "service_state": "Состояние разрешённых служб",
}
_Unit = Literal["systemd-journald.service", "cron.service", "wazuh-agent.service"]
_SERVICES = {"systemd-journald.service", "cron.service", "wazuh-agent.service"}
_Channel = Literal["system_journal"]
_Section = Literal["os_summary", "event_channels", "event_metadata", "service_state"]


class ReportInvalid(ValueError):
    """An untrusted report is not usable; never expose contents in errors."""


class _Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class _Os(_Strict):
    distribution: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,31}$", max_length=32)]
    release: Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$", max_length=32)] | None
    kernel: Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,95}$", max_length=96)]
    architecture: Literal["x86_64", "aarch64", "i686", "armv7l"]


class _ChannelMetadata(_Strict):
    channel: _Channel
    available: bool
    sample_count: Annotated[int, Field(ge=0, le=16)]


class _Event(_Strict):
    channel: _Channel
    source: _Unit
    event_id: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$", max_length=32)] | None
    occurred_at: Annotated[str, Field(max_length=33)]
    priority: Annotated[int, Field(ge=0, le=7)]


class _Service(_Strict):
    service: _Unit
    state: Literal["active", "inactive", "failed", "activating", "deactivating", "reloading", "not_found"]


class _Metadata(_Strict):
    os_summary: _Os | None = None
    event_channels: Annotated[list[_ChannelMetadata], Field(min_length=1, max_length=1)] | None = None
    event_metadata: Annotated[list[_Event], Field(max_length=16)] | None = None
    service_state: Annotated[list[_Service], Field(min_length=3, max_length=3)] | None = None


class _Report(_Strict):
    schema_id: Literal["siem-triage-linux-v1"] = Field(alias="schema")
    request_id: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
    incident_id: Annotated[int, Field(gt=0, le=2**31 - 1)]
    agent_id: Annotated[str, Field(pattern=r"^[0-9]{3,8}$")]
    collected_at: Annotated[str, Field(max_length=33)]
    artifacts: _Metadata
    errors: Annotated[list[_Section], Field(max_length=4)]


def _utc(value: str) -> datetime:
    if not _RFC3339_UTC.fullmatch(value):
        raise ReportInvalid
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _unique(pairs: list[tuple[str, object]]) -> dict:
    value = {}
    for key, item in pairs:
        if key in value:
            raise ReportInvalid
        value[key] = item
    return value


def _non_json(_: str) -> None:
    raise ReportInvalid


@contextmanager
def _agent_directory(agent_id: str):
    """Traverse a pre-provisioned Linux mount via directory FDs, never symlinks."""
    root = settings.triage_report_root
    if (os.name != "posix" or not isinstance(root, str) or not root.startswith("/")
            or root == "/" or len(root) > 1024 or "\x00" in root or not _AGENT_ID.fullmatch(agent_id)):
        raise OSError("report mount not configured")
    parts = root.rstrip("/").split("/")[1:]
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise OSError("report mount not configured")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in (*parts, agent_id):
            leaf = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = leaf
        if os.fstat(fd).st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise OSError("untrusted report directory")
        yield fd
    finally:
        os.close(fd)


def _read_report(agent_id: str, request_id: str) -> bytes | None:
    if not _NONCE.fullmatch(request_id):
        raise ReportInvalid
    with _agent_directory(agent_id) as directory:
        try:
            fd = os.open(request_id + ".json",
                         os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        except FileNotFoundError:
            return None
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                    info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) or not 0 < info.st_size <= MAX_REPORT_BYTES):
                raise ReportInvalid
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(MAX_REPORT_BYTES + 1)
            if len(data) != info.st_size or len(data) > MAX_REPORT_BYTES:
                raise ReportInvalid
            return data
        finally:
            os.close(fd)


def _approved_target(scope: dict) -> dict:
    configured = settings.triage_allowed_targets
    if not configured or len(configured) > 16_384:
        raise PlanUnavailable("Трианж не настроен для этого актива.")
    try:
        bindings = json.loads(configured, object_pairs_hook=_unique, parse_constant=_non_json)
        rec = bindings.get(str(scope["asset_id"])) if isinstance(bindings, dict) and len(bindings) <= 64 else None
    except (ValueError, KeyError, RecursionError):
        rec = None
    agent = rec.get("agent_id") if isinstance(rec, dict) else None
    if (not isinstance(rec, dict) or rec.keys() != {"asset_name", "agent_id", "registered_at", "platform"}
            or rec["asset_name"] != scope.get("asset_name") or not isinstance(agent, str)
            or not _AGENT_ID.fullmatch(agent) or int(agent) == 0 or agent != scope.get("observed_agent_id")
            or not isinstance(rec["registered_at"], str) or not (1 <= len(rec["registered_at"]) <= 80)
            or not rec["registered_at"].isprintable()
            or not isinstance(rec["platform"], str) or rec["platform"] not in LINUX_TRIAGE_PLATFORMS):
        raise PlanUnavailable("Актив и зарегистрированный Linux-агент не входят в разрешённый профиль Трианжа.")
    if (agent == settings.triage_report_receiver_agent_id
            and sum(isinstance(item, dict) and item.get("agent_id") == agent for item in bindings.values()) != 1):
        raise PlanUnavailable("Для HTTPS-возврата агент должен соответствовать ровно одному активу.")
    return {"name": rec["asset_name"], "id": agent, "registered_at": rec["registered_at"],
            "platform": rec["platform"]}


def _receiver_key_text() -> str:
    key = settings.triage_report_receiver_key
    if hasattr(key, "get_secret_value"):
        return key.get_secret_value()
    return key if isinstance(key, str) else ""


def signed_receiver_settings() -> tuple[str, bytes] | None:
    """Read the one opt-in lab return credential, without exposing its value."""
    agent_id, key = settings.triage_report_receiver_agent_id, _receiver_key_text()
    if (not _AGENT_ID.fullmatch(agent_id) or int(agent_id) == 0
            or not re.fullmatch(r"[a-f0-9]{64}", key, re.ASCII) or key == "0" * 64):
        return None
    return agent_id, bytes.fromhex(key)


def _report_source(agent_id: str) -> str:
    receiver = signed_receiver_settings()
    if receiver is None and (settings.triage_report_receiver_agent_id or _receiver_key_text()):
        raise PlanUnavailable("Настройки защищённого HTTPS-возврата Трианжа неполны.")
    if receiver is not None and receiver[0] == agent_id:
        return SIGNED_REPORT_SOURCE
    try:
        with _agent_directory(agent_id):
            pass
    except OSError:
        raise PlanUnavailable("Недоступен выделенный каталог отчётов Трианжа этого агента.") from None
    return FILE_REPORT_SOURCE


def prepare_triage_route(scope: dict) -> dict:
    target = _approved_target(scope)
    source = _report_source(target["id"])
    manager = manager_identity()
    try:
        with WazuhClient() as client:
            confirmed = client.matches_agent(target, linux_platform=target["platform"])
    except WazuhAPIError:
        raise PlanUnavailable("Не удалось проверить регистрацию Linux-агента в Wazuh.") from None
    if not confirmed:
        raise PlanUnavailable("Реестр Wazuh не подтвердил допущенную регистрацию Linux-агента.")
    return {"scope": scope, "recipient": target, "manager": manager, "triage_profile": PROFILE,
            "triage_report_source": source}


def ensure_triage_route(route: dict) -> None:
    if (not isinstance(route, dict) or route.get("triage_profile") != PROFILE
            or not isinstance(route.get("scope"), dict)):
        raise PlanUnavailable("Нужен свежий маршрут ограниченного Linux-Трианжа.")
    target = _approved_target(route["scope"])
    if (route.get("recipient") != target or route.get("triage_report_source", FILE_REPORT_SOURCE)
            != _report_source(target["id"])):
        raise PlanUnavailable("Изменился допущенный маршрут или транспорт Linux-Трианжа.")


def _parse_report(data: bytes, *, job: dict, incident_id: int, agent_id: str,
                  platform: str, started: datetime, now: datetime) -> dict:
    try:
        parsed = json.loads(data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_non_json)
        report = _Report.model_validate(parsed)
        timestamp = _utc(report.collected_at)
        if (report.request_id != job["request_id"] or report.incident_id != incident_id or report.agent_id != agent_id
                or not started - CLOCK_TOLERANCE <= timestamp <= min(now + CLOCK_TOLERANCE, started + REPORT_WINDOW)):
            raise ReportInvalid
        artifacts = report.artifacts
        present = {key for key in _LABELS if getattr(artifacts, key) is not None}
        missing = set(_LABELS) - present
        if (len(report.errors) != len(missing) or set(report.errors) != missing
                or set(parsed["artifacts"]) != present):
            raise ReportInvalid
        if artifacts.os_summary is not None and artifacts.os_summary.distribution != platform:
            raise ReportInvalid
        if artifacts.service_state and {e.service for e in artifacts.service_state} != _SERVICES:
            raise ReportInvalid
        events = artifacts.event_metadata
        journal = artifacts.event_channels[0] if artifacts.event_channels is not None else None
        if ((journal is None and events is not None)
                or (journal is not None and (journal.available != (events is not None)
                                             or journal.sample_count != len(events or [])))):
            raise ReportInvalid
        for event in events or []:
            if not timestamp - EVENT_WINDOW <= _utc(event.occurred_at) <= timestamp:
                raise ReportInvalid
        # Only absent sections are omitted. A rolling release or a journal
        # event with no MESSAGE_ID legitimately carries a null inside its section.
        data = artifacts.model_dump(include=present)
    except (ValueError, UnicodeError, ValidationError, RecursionError):
        raise ReportInvalid from None
    result = [{"kind": key, "label": label, "data": data[key]} for key, label in _LABELS.items() if key in data]
    if not ({"os_summary", "service_state"} & present or (journal is not None and journal.available)):
        return {"state": "failed", "detail": "Ни один разрешённый раздел на агенте не удалось собрать.",
                "artifacts": [], "errors": sorted(missing)}
    return {
        "state": "partial" if missing else "collected",
        "detail": "Доступен неполный отчёт Трианжа." if missing else "Проверенный отчёт Трианжа доступен.",
        "collected_at": report.collected_at, "artifacts": result, "errors": sorted(missing),
    }


def _failure(code: str, detail: str) -> dict:
    return {"state": "failed", "detail": detail, "artifacts": [], "errors": [code]}


def _attempt_context(incident: Incident, record: ResponseAction) -> tuple[dict, dict, dict] | None:
    meta = record.metadata_json
    if not isinstance(meta, dict):
        return None
    route, job = meta.get("route"), meta.get("triage")
    if not isinstance(route, dict) or not isinstance(job, dict) or not isinstance(route.get("scope"), dict):
        return None
    scope = route["scope"]
    if (record.incident_id != incident.id or record.action_type != "collect_evidence"
            or meta.get("mode") != "real" or job.get("profile") != PROFILE
            or route.get("triage_profile") != PROFILE or not isinstance(route.get("recipient"), dict)
            or incident.asset_id is None or incident.asset_id != scope.get("asset_id")
            or incident.asset is None or incident.asset.name != scope.get("asset_name")):
        return None
    return meta, route, job


def _finalize(
    db: Session, incident: Incident, record: ResponseAction, result: dict,
    *, user_id: int | None = None, receipt_sha256: str | None = None,
) -> dict:
    """The caller holds the incident lock and has verified the frozen attempt."""
    meta = record.metadata_json
    route, job = meta["route"], meta["triage"]
    receipt = {"receipt_sha256": receipt_sha256} if receipt_sha256 is not None else {}
    record.metadata_json = {**meta, "triage": {**job, "report": result, **receipt}}
    marker = (incident.manual_actions or {}).get(record.action_type) or {}
    if marker.get("attempt_id") == record.id:
        incident.manual_actions = {
            **(incident.manual_actions or {}),
            record.action_type: {**marker, "triage_state": result["state"]},
        }
    audit("triage_report_finalized", {
        "attempt_id": record.id, "profile": PROFILE, "state": result["state"],
        "agent_id": route["recipient"]["id"], "asset_id": route["scope"]["asset_id"],
        "artifact_kinds": [item["kind"] for item in result["artifacts"]], "errors": result["errors"],
        **({"transport": SIGNED_REPORT_SOURCE} if receipt_sha256 is not None else {}),
    }, db=db, incident_id=incident.id, user_id=user_id)
    return {"attempt_id": record.id, **result}


def final_view(
    db: Session, incident: Incident, record: ResponseAction, user_id: int,
) -> dict | None:
    """Reconcile only an exact attempt under the incident lock; no external API calls."""
    context = _attempt_context(incident, record)
    if context is None:
        return None
    meta, route, job = context
    if isinstance(result := job.get("report"), dict):
        return {"attempt_id": record.id, **result}

    agent_id = route["recipient"]["id"]
    now = datetime.now(timezone.utc)
    started = datetime.fromisoformat(meta["started_at"])
    waiting = {"state": "awaiting", "detail": "Подтверждённого отчёта от Linux-агента пока нет.",
               "artifacts": [], "errors": []}
    if meta.get("state") == "not_started":
        result = _failure("not_dispatched", "Сбор не был отправлен подтверждённому агенту.")
    elif meta.get("state") == "dispatching":
        if now - started <= REPORT_WINDOW:
            return {"attempt_id": record.id, **waiting}
        result = _failure("report_timeout", "Не получено результата отправки запроса на сбор.")
    else:
        try:
            ensure_triage_route(route)
            data = (None if route.get("triage_report_source") == SIGNED_REPORT_SOURCE
                    else _read_report(agent_id, job["request_id"]))
            if data is None:
                if now - started <= REPORT_WINDOW:
                    return {"attempt_id": record.id, **waiting}
                result = _failure("report_timeout", "За отведённое время проверенный отчёт не получен.")
            else:
                result = _parse_report(data, job=job, incident_id=incident.id, agent_id=agent_id,
                                       platform=route["recipient"]["platform"], started=started, now=now)
        except ReportInvalid:
            result = _failure("report_invalid", "Отчёт отклонён: область сбора или формат не подтверждены.")
        except (OSError, PlanUnavailable):
            result = _failure("report_unavailable", "Доверенный каталог или безопасный файл отчёта недоступен.")

    return _finalize(db, incident, record, result, user_id=user_id)
