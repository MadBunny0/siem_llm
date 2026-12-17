"""Диспетчер реального исполнения ответных действий (stage-20/23).

Глава 3.4 (p:116) описывает реагирование; stage-23 исполняет playbook
через Wazuh Manager API (active response): менеджер доставляет команду
кастомного AR-скрипта wazuh-агенту на ВМ актива, где она меняет состояние
узла по-настоящему (iptables/passwd) — docs/E2E_STAND.md. Исполнение
всегда реальное (режим симуляции удалён по явной команде пользователя
2026-11-05 — история в analysis/DEVIATIONS.md); DVE-политика (уровень
риска, playbook, подтверждение критического актива) от способа доставки
команды не зависит.

Поток реального исполнения:
  инцидент → актив (Incident.asset) → wazuh-агент по имени актива
  (WazuhClient.find_agent_id) → PUT /active-response → РЕАЛЬНОЕ изменение
  на ВМ → результат + запись ResponseAction (аргументы отката — в
  metadata_json) + аудит.

Действия, не требующие цели-нарушителя (PASSIVE_ACTIONS в DVE): monitor и
collect_evidence исполняются на самой ВМ актива через AR-скрипты
monitor-incident.sh / collect-evidence.sh — мониторинг ведёт ФАЙЛ на ВМ
(/var/ossec/siem-monitor/monitor-<инцидент>.log, 10 минут снимков соединений),
сбор доказательств создаёт ФАЙЛ-БАНДЛ (/var/ossec/evidence/...). Цель обоих —
номер инцидента (именованные файлы), физический эффект оператор проверяет
по SSH. Ранее обе ветки были «бумажными» (только аудит) — физические эффекты
добавлены по правке заказчика 2026-11-29; внутренний снимок инцидента
(события + анализы) остаётся дополнением к бандлу в collect_evidence.

Активные записи ResponseAction (mode=real, без undone_at) видны во вкладке
«Реакции (ВМ)» (GET /responses/state) и отменяются обратными AR-командами
при «Сбросить реакции» (undo_real_action / undo_incident_real_actions).
"""

import logging
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Analysis, Incident, Playbook, ResponseAction
from app.services.audit import audit
from app.services.playbook import load_playbook_by_action
from app.services.validation import PASSIVE_ACTIONS
from app.services.wazuh_api import WazuhAPIError, WazuhClient

logger = logging.getLogger("execution")

# действие playbook → (AR-команда менеджера, аргумент исполнения, аргумент
# отката). Первый элемент аргументов — команда скрипта (add/delete/lock/
# unlock), второй — цель (IP/учётка) из событий инцидента; isolate-host
# цели не требует (команда работает на самом агенте).
#
# Префикс '!' перед именем скрипта обязателен (Wazuh 4.2+, src/os_execd):
# агентский execd исполняет команду без префикса только если она
# зарегистрирована в ar.conf, который менеджер кастомным командам
# не отдаёт (ERROR 1311 «Invalid command name») — имя с '!' заставляет
# execd исполнить скрипт напрямую из active-response/bin. Параметры
# скрипт получает JSON'ом через stdin (argv пуст, протокол Wazuh 4.2+).
WAZUH_AR_COMMANDS: dict[str, tuple[str, str, str | None]] = {
    "block_ip": ("!block-ip.sh", "add", "delete"),
    "disable_account": ("!lock-account.sh", "lock", "unlock"),
    "isolate_host": ("!isolate-host.sh", "add", "delete"),
    # правка заказчика (2026-11-29): физические эффекты для «пассивных»
    # playbook — файл мониторинга и бандл доказательств на ВМ актива
    "monitor": ("!monitor-incident.sh", "start", "stop"),
    "collect_evidence": ("!collect-evidence.sh", "collect", "seal"),
    # Разрыв VPN-сессии — одноразовое, необратимое действие.
    "terminate_vpn": ("!kill-vpn.sh", "kill", None),
}


def _incident_context(incident: Incident) -> dict:
    """Параметры действия из данных инцидента: атакующий IP и учётная запись —
    из последнего события инцидента, где они заполнены."""
    src_ip, user = None, None
    for event in sorted(incident.events, key=lambda e: e.timestamp):
        if event.src_ip:
            src_ip = event.src_ip
        if event.user:
            user = event.user
    return {
        "src_ip": src_ip,
        "user": user,
        "asset_name": incident.asset.name if incident.asset else None,
        # цель monitor/collect_evidence: файлы на ВМ именуются по инциденту
        "incident_id": incident.id,
    }


def _action_target(action: str, context: dict) -> str | None:
    """Цель действия из событий инцидента: block_ip ← src_ip,
    disable_account ← user, isolate_host ← имя актива,
    monitor/collect_evidence ← номер инцидента (именованные файлы на ВМ),
    terminate_vpn ← учётная запись (VPN common name). None — данных нет."""
    if action == "block_ip":
        return context.get("src_ip")
    if action == "disable_account":
        return context.get("user")
    if action == "isolate_host":
        return context.get("asset_name")
    if action in ("monitor", "collect_evidence"):
        incident_id = context.get("incident_id")
        return str(incident_id) if incident_id is not None else None
    if action == "terminate_vpn":
        return context.get("user")
    return None


def _ar_arguments(command: str, verb: str, target: str | None) -> list[str]:
    """Аргументы AR-команды: block-ip/lock-account получают цель вторым
    аргументом, isolate-host работает без цели."""
    if "isolate-host" in command:
        return [verb]
    return [verb, target or ""]


def _playbook_result(action: str, playbook: Playbook | None) -> dict:
    """Общая шапка execution-словаря реального исполнения: playbook-описание
    в ответе независимо от исхода доставки команды. playbook передаётся
    вызывающим — загружен один раз на запрос (legacy-cleanup: раньше
    execute-action читал его из БД трижды)."""
    return {
        "executed": False,
        "mode": "real",
        "action": action,
        "playbook": playbook.name if playbook else None,
        "playbook_description": playbook.description if playbook else None,
        "playbook_steps": playbook.steps if playbook else None,
        "targets": [],
    }


def execute_real_action(
    db: Session,
    incident: Incident,
    action: str,
    requested_by: str | None = None,
    playbook: Playbook | None = None,
) -> dict:
    """Реальная реакция playbook на ВМ актива через Wazuh active response API.

    Возвращает execution-словарь, совместимый с execute_playbook
    (executed/mode/action + playbook-описание): mode="real". Данные
    доставки команды — в result["targets"][0], цель действия (IP/учётка/
    актив) — в result["target"] (эндпоинт кладёт её в отметку
    manual_actions). Ошибки не поднимают исключение — оператор видит
    причину в результате. ResponseAction сохраняется только при
    исполненной реакции: активные записи — источник отката и сводки
    «Реакции (ВМ)», неудачная попытка реального эффекта не оставляет.

    playbook — сценарий, уже загруженный валидацией роутера
    (_validate_with_playbook); None — загрузить здесь (прямые вызовы
    сервисов и тестов).
    """
    if playbook is None:
        playbook = load_playbook_by_action(db, action)
    result = _playbook_result(action, playbook)
    context = _incident_context(incident)

    # --- Активные действия: AR-команда через менеджера ---------------------
    # monitor и collect_evidence тоже физические (правка заказчика 2026-11-29):
    # monitor-incident.sh ведёт файл мониторинга на ВМ, collect-evidence.sh
    # создаёт бандл доказательств. Цель обоих — номер инцидента (именованные
    # файлы), CONFIRMATION_REQUIRED не задействован (безопасные операции).
    command, verb, _undo_verb = WAZUH_AR_COMMANDS.get(action, (None, None, None))
    if command is None:
        result["reason"] = "unsupported_action"
        result["result"] = (
            f"Действие {action} не поддерживается Wazuh active response"
        )
        audit(
            "real_action_skipped",
            {"action": action, "reason": "unsupported_action"},
            db=db,
            incident_id=incident.id,
        )
        return result

    if incident.asset_id is None or incident.asset is None:
        result["reason"] = "no_target"
        result["result"] = (
            "Реальное исполнение недоступно: инцидент не привязан к активу"
        )
        audit(
            "real_action_skipped",
            {"action": action, "reason": "no_target", "asset_id": None},
            db=db,
            incident_id=incident.id,
        )
        return result

    target = _action_target(action, context)
    if target is None:
        result["reason"] = "missing_parameters"
        result["result"] = (
            "В событиях инцидента нет данных цели действия (IP-адрес источника "
            "или учётная запись) — действие не может быть исполнено"
        )
        audit(
            "real_action_skipped",
            {"action": action, "reason": "missing_parameters"},
            db=db,
            incident_id=incident.id,
        )
        return result

    asset = incident.asset
    result["target"] = target

    with WazuhClient() as client:
        # цель доставки: wazuh-агент по имени актива
        try:
            agent_id = client.find_agent_id(asset.name)
        except WazuhAPIError as exc:
            return _fail_active(db, incident, action, result, context, requested_by, exc)

        if agent_id is None:
            result["reason"] = "no_target"
            result["result"] = (
                "Реальное исполнение недоступно: для актива инцидента нет "
                "wazuh-агента в менеджере (агент не установлен или не "
                "зарегистрирован — см. docs/E2E_STAND.md)"
            )
            audit(
                "real_action_skipped",
                {
                    "action": action,
                    "reason": "no_target",
                    "asset_id": asset.id,
                    "asset": asset.name,
                },
                db=db,
                incident_id=incident.id,
            )
            return result

        arguments = _ar_arguments(command, verb, target)
        entry = {
            "target": asset.name,
            "agent_id": agent_id,
            "agent_name": asset.name,
            "command": command,
            "arguments": arguments,
        }
        result["targets"].append(entry)
        try:
            response = client.active_response(agent_id, command, arguments)
        except WazuhAPIError as exc:
            return _fail_active(db, incident, action, result, context, requested_by, exc, entry)

        entry["executed"] = True
        entry["response"] = response
        result["executed"] = True
        if action == "monitor":
            result["result"] = (
                f"Мониторинг инцидента {incident.id} запущен на ВМ актива "
                f"({asset.name}): файл /var/ossec/siem-monitor/"
                f"monitor-{incident.id}.log — снимки соединений 10 минут; "
                "проверка по SSH из сценария"
            )
        elif action == "collect_evidence":
            snapshot = _collect_incident_snapshot(db, incident)
            result["snapshot"] = snapshot
            result["result"] = (
                f"Бандл доказательств инцидента {incident.id} собран на ВМ "
                f"актива ({asset.name}): /var/ossec/evidence/"
                f"evidence-incident-{incident.id}-*.txt (процессы, соединения, "
                "входы, учётные записи, firewall); внутренний снимок событий — "
                "в реакции (вкладка «Реакции (ВМ)»)"
            )
        else:
            result["result"] = (
                f"Команда {command} {' '.join(arguments)} принята Wazuh Manager "
                f"для агента {agent_id} ({asset.name}) — эффект на ВМ можно "
                "проверить по сценарию (docs/E2E_SCENARIOS.md)"
            )

    _save_response_action(db, incident, action, result, context, requested_by, playbook)
    audit(
        "real_action_executed",
        {
            "action": action,
            "mode": "real",
            "target": target,
            "command": command,
            "arguments": arguments,
            "agent_id": agent_id,
            "by": requested_by,
        },
        db=db,
        incident_id=incident.id,
    )
    return result


def _fail_active(
    db: Session,
    incident: Incident,
    action: str,
    result: dict,
    context: dict,
    requested_by: str | None,
    exc: WazuhAPIError,
    entry: dict | None = None,
) -> dict:
    """Единый исход неудачного активного действия: reason=target_unreachable,
    ответ API — в результат и в audit; ResponseAction не пишется (реального
    эффекта нет — отменять нечего)."""
    result["reason"] = "target_unreachable"
    if entry is not None:
        entry["executed"] = False
        entry["error"] = str(exc)
    result["result"] = f"Реакция не выполнена — Wazuh API вернул ошибку: {exc}"
    audit(
        "real_action_failed",
        {
            "action": action,
            "mode": "real",
            "reason": "target_unreachable",
            "error": str(exc),
            "by": requested_by,
        },
        db=db,
        incident_id=incident.id,
    )
    return result


def _requires_wazuh_rollback(action: str) -> bool:
    mapping = WAZUH_AR_COMMANDS.get(action)
    return mapping is not None and mapping[2] is not None


def undo_real_action(
    db: Session,
    incident: Incident,
    action: str,
    target: str | None,
    client: WazuhClient | None = None,
    agent_id: str | None = None,
) -> dict:
    """Обратная AR-реакция (stage-23): block_ip → delete IP, disable_account →
    unlock, isolate_host → delete (снятие изоляции, скрипт isolate-host.sh
    принимает add|delete). Best-effort: результат {executed, detail} без
    исключений — ошибки уходят в ответ reset-actions. Необратимые действия
    возвращают rollback_not_supported без обращения к Wazuh.

    client/agent_id — общая сессия менеджера для цикла отката
    (undo_incident_real_actions: одна аутентификация и один список агентов
    на все записи — legacy-cleanup, раньше каждая запись платила и тем и
    другим). Без них вызов самодостаточен: своя сессия + поиск агента.

    monitor/collect_evidence тоже откатываются AR-командой (stop/seal,
    правка заказчика 2026-11-29): мониторинг останавливается (файл
    сохраняется), на бандл доказательств ставится печать (файл —
    доказательство, не удаляется).
    """
    mapping = WAZUH_AR_COMMANDS.get(action)
    if mapping is None:
        return {
            "action": action,
            "executed": True,
            "detail": "Пассивное действие — отменять нечего, отметка снята",
        }
    command, _verb, undo_verb = mapping
    if undo_verb is None:
        return {
            "action": action,
            "executed": False,
            "reason": "rollback_not_supported",
            "detail": "Разрыв VPN-сессии необратим. Повторная команда не отправлена.",
        }
    asset = incident.asset
    if asset is None:
        return {
            "action": action,
            "executed": False,
            "detail": "Инцидент не привязан к активу — отмена невозможна",
        }
    if client is not None:
        return _undo_deliver(client, agent_id, asset.name, action, command, undo_verb, target)
    try:
        with WazuhClient() as own_client:
            return _undo_deliver(
                own_client,
                own_client.find_agent_id(asset.name),
                asset.name,
                action,
                command,
                undo_verb,
                target,
            )
    except WazuhAPIError as exc:
        return {"action": action, "executed": False, "detail": str(exc)}


def _undo_deliver(
    client: WazuhClient,
    agent_id: str | None,
    asset_name: str,
    action: str,
    command: str,
    undo_verb: str,
    target: str | None,
) -> dict:
    """Доставка обратной команды уже проверенного обратимого действия."""
    if agent_id is None:
        return {
            "action": action,
            "executed": False,
            "detail": (
                f"Wazuh-агент актива {asset_name} отсутствует в "
                "менеджере — обратная команда не доставляется "
                "(эффект на ВМ снимается вручную, см. E2E_STAND.md)"
            ),
        }
    arguments = _ar_arguments(command, undo_verb, target)
    try:
        client.active_response(agent_id, command, arguments)
    except WazuhAPIError as exc:
        return {"action": action, "executed": False, "detail": str(exc)}
    return {
        "action": action,
        "executed": True,
        "detail": (
            f"Обратная команда {command} {' '.join(arguments)} принята "
            f"менеджером для агента {agent_id} ({asset_name})"
        ),
    }


def undo_incident_real_actions(
    db: Session,
    incident: Incident,
    requested_by: str | None = None,
) -> list[dict]:
    """Отмена обратимых реакций инцидента при сбросе отметок.

    Только успешные откаты получают undone_at/undone_by. Для необратимых
    действий указывается причина, без отправки команды и изменения записи.
    Клиент менеджера и ID агента используются повторно только когда есть
    действия, требующие обратной команды.
    """
    results: list[dict] = []
    records = list(
        db.scalars(
            select(ResponseAction).where(ResponseAction.incident_id == incident.id)
        ).all()
    )
    active: list[tuple[ResponseAction, dict]] = []
    for record in records:
        metadata = dict(record.metadata_json or {})
        if metadata.get("mode") != "real" or metadata.get("undone_at"):
            continue
        active.append((record, metadata))

    def _apply(record: ResponseAction, metadata: dict, outcome: dict) -> None:
        result_row = {
            "action": record.action_type,
            "executed": outcome.get("executed", False),
            "detail": outcome.get("detail"),
        }
        if outcome.get("reason"):
            result_row["reason"] = outcome["reason"]
        if outcome.get("executed"):
            metadata["undone_at"] = datetime.now(timezone.utc).isoformat()
            metadata["undone_by"] = requested_by
            record.metadata_json = metadata  # полное переприсвоение JSON-колонки
            db.add(record)
            audit(
                "real_action_undone",
                {
                    "action": record.action_type,
                    "target": metadata.get("target"),
                    "by": requested_by,
                },
                db=db,
                incident_id=incident.id,
            )
        results.append(result_row)

    needs_manager = any(_requires_wazuh_rollback(record.action_type) for record, _ in active)
    if needs_manager and incident.asset is not None:
        try:
            with WazuhClient() as client:
                agent_id = client.find_agent_id(incident.asset.name)
                for record, metadata in active:
                    _apply(
                        record,
                        metadata,
                        undo_real_action(
                            db,
                            incident,
                            record.action_type,
                            metadata.get("target"),
                            client=client,
                            agent_id=agent_id,
                        ),
                    )
            db.flush()
            return results
        except WazuhAPIError as exc:
            # Ошибка менеджера относится только к действиям, требующим AR.
            for record, metadata in active:
                action = record.action_type
                outcome = (
                    {"action": action, "executed": False, "detail": str(exc)}
                    if _requires_wazuh_rollback(action)
                    else undo_real_action(db, incident, action, metadata.get("target"))
                )
                _apply(record, metadata, outcome)
            db.flush()
            return results
    for record, metadata in active:
        _apply(
            record,
            metadata,
            undo_real_action(db, incident, record.action_type, metadata.get("target")),
        )
    db.flush()
    return results


def _collect_incident_snapshot(db: Session, incident: Incident) -> dict:
    """Снимок доказательств по инциденту: события + анализы (внутренний,
    без агента — снимок состояния ВМ удалён вместе с агентами stage-20)."""
    events = [
        {
            "id": e.id,
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
            "source": e.source,
            "event_type": e.event_type,
            "user": e.user,
            "src_ip": e.src_ip,
        }
        for e in incident.events
    ]
    analyses = list(
        db.scalars(
            select(Analysis).where(Analysis.incident_id == incident.id).order_by(Analysis.created_at)
        ).all()
    )
    return {
        "incident_id": incident.id,
        "severity": incident.severity,
        "status": incident.status,
        "risk_score": incident.risk_score,
        "events": events,
        "analyses_count": len(analyses),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }


def _save_response_action(
    db: Session,
    incident: Incident,
    action: str,
    result: dict,
    context: dict,
    requested_by: str | None,
    playbook: Playbook | None,
) -> None:
    """Запись исполненного действия в ResponseAction: metadata_json хранит
    цель, AR-команду с аргументами и аргументы отката (undo) — источник
    сводки «Реакции (ВМ)» и отката при reset-actions. Секция snapshot
    дублирует объёмные данные, в результат она попадает по ссылке.
    playbook передаётся вызывающим (загружен один раз на запрос)."""
    if playbook is None:
        return
    snapshot = result.pop("snapshot", None)
    wazuh_target = result.get("targets") or [{}]
    wazuh = wazuh_target[0] if result.get("targets") else None
    metadata = {
        "mode": "real",
        "target": result.get("target"),
        "context": context,
        "requested_by": requested_by,
    }
    if wazuh:
        metadata["wazuh"] = {
            "agent_id": wazuh.get("agent_id"),
            "agent_name": wazuh.get("agent_name"),
            "command": wazuh.get("command"),
            "arguments": wazuh.get("arguments"),
        }
        undo_verb = WAZUH_AR_COMMANDS[action][2]
        if undo_verb is not None:
            metadata["undo_arguments"] = _ar_arguments(
                wazuh["command"], undo_verb, result.get("target")
            )
    if snapshot is not None:
        metadata["snapshot"] = snapshot
    db.add(
        ResponseAction(
            incident_id=incident.id,
            playbook_id=playbook.id,
            action_type=action,
            executed_at=datetime.now(timezone.utc),
            result=result.get("result"),
            initiated_by=f"manual:{requested_by or 'operator'}",
            metadata_json=metadata,
        )
    )
    db.flush()
    result["snapshot"] = snapshot  # вернуть снимок в ответ endpoint'а
