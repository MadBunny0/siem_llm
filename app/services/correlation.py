from datetime import timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import CorrelationRule, Event, Incident, incident_events


def load_correlation_rules(db: Session) -> list[CorrelationRule]:
    """Загрузка активных правил корреляции из БД (согласно Главе 3.2 — CorrelationRule).

    Порядок детерминирован (приоритет ↓, затем id) — выбор правила при
    срабатывании нескольких не зависит от произвольного порядка строк БД.
    """
    return list(db.scalars(
        select(CorrelationRule)
        .where(CorrelationRule.is_active.is_(True))
        .order_by(CorrelationRule.priority.desc(), CorrelationRule.id)
    ).all())


def _event_type_values(event: Event) -> list[str]:
    """Все значения типа события: event_type + группы правила Wazuh.

    Реальные алерты Wazuh аккумулируют группы служебными тегами вперёд
    (например ["syslog", "sshd", "authentication_failed"]), таксономическая
    группа оказывается последней, а event_type у нас = groups[0] (§3.3.1).
    Поэтому условия правил сопоставляются со всем набором групп (stage-11) —
    иначе seed-правила не срабатывали бы на настоящем стенде.
    """
    values = []
    if event.event_type:
        values.append(str(event.event_type))
    groups = (event.raw_data or {}).get("rule", {}).get("groups") or []
    values.extend(str(g) for g in groups if g)
    return values


def match_condition(event: Event, condition: dict) -> bool:
    """Проверка одного условия правила корреляции."""
    field = condition.get("field")
    operator = condition.get("operator", "eq")
    expected = condition.get("value")

    if field == "event_type":
        values = _event_type_values(event)
        if operator == "like":
            return any(str(expected) in v for v in values)
        if operator == "eq":
            return any(v == str(expected) for v in values)
        if operator == "in":
            expected_list = [str(v) for v in expected]
            return any(v in expected_list for v in values)
        if operator == "neq":
            return all(v != str(expected) for v in values)
        return False

    if field == "src_ip":
        actual = event.src_ip
    elif field == "user":
        actual = event.user
    elif field == "criticality":
        actual = event.criticality_level
    else:
        actual = (event.raw_data or {}).get("data", {}).get(field)

    if actual is None:
        return False

    if operator == "eq":
        return str(actual) == str(expected)
    if operator == "neq":
        return str(actual) != str(expected)
    if operator == "in":
        return str(actual) in [str(v) for v in expected]
    if operator == "like":
        return str(expected) in str(actual)

    return False


def check_rule_conditions(rule: CorrelationRule, event: Event) -> bool:
    """Проверка всех условий правила корреляции."""
    # A Wazuh agent startup notice can be context, never rule evidence.
    raw_rule = (event.raw_data or {}).get("rule") or {}
    if str(raw_rule.get("id")) == "501" and "ossec" in _event_type_values(event):
        return False
    conditions = rule.conditions or []
    return all(match_condition(event, cond) for cond in conditions)


def match_factor_count(event_a: Event, event_b: Event) -> int:
    """Сколько признаков совпало у двух событий (0–3): IP, учётная запись, актив.

    Используется как мера «достоверности результатов корреляции» (§3.3.3, p:74):
    чем больше совпавших признаков, тем выше уверенность, что события связаны.
    """
    factors = 0
    if event_a.src_ip and event_a.src_ip == event_b.src_ip:
        factors += 1
    if event_a.user and event_a.user == event_b.user:
        factors += 1
    if event_a.asset_id is not None and event_a.asset_id == event_b.asset_id:
        factors += 1
    return factors


def _candidate_conditions(event: Event) -> list:
    """SQL-условия совпадения атрибутов события (только по непустым полям)."""
    conditions = []
    if event.src_ip:
        conditions.append(Event.src_ip == event.src_ip)
    if event.user:
        conditions.append(Event.user == event.user)
    if event.asset_id is not None:
        conditions.append(Event.asset_id == event.asset_id)
    return conditions


def evaluate_correlation(db: Session, event: Event) -> tuple[CorrelationRule | None, list[Event], float]:
    """Оценка активных правил корреляции для события (§3.3.2 ВКР).

    Связанными считаются события того же временного окна, совпадающие
    с текущим по IP-адресу источника, учётной записи или защищаемому активу
    (p:59) — совпадение проверяется в SQL, а не перебором всех событий окна.
    Порог повторений считаем только по событиям, удовлетворяющим тому же
    правилу. Остальные совпавшие по области события остаются контекстом
    инцидента и могут связывать события разных правил.
    При срабатывании нескольких правил выбирается правило с наибольшим
    приоритетом.

    Возвращает (сработавшее правило, связанные события, достоверность
    корреляции 1/3…1.0 — средняя доля совпавших признаков) либо
    (None, [], 0.0), если ни одно правило не сработало — тогда инцидент
    не формируется, а событие сохраняется в БД до появления
    дополнительных событий (p:60).
    """
    best_rule: CorrelationRule | None = None
    best_related: list[Event] = []
    best_confidence = 0.0
    best_match_count = 0

    for rule in load_correlation_rules(db):
        if not check_rule_conditions(rule, event):
            continue
        conditions = _candidate_conditions(event)
        if not conditions:
            continue  # не с чем сопоставлять — событие без IP/учётки/актива
        window = rule.time_window_minutes if rule.time_window_minutes else settings.correlation_window_minutes
        start = event.timestamp - timedelta(minutes=window)
        end = event.timestamp + timedelta(minutes=window)
        # совпадение атрибутов отфильтровывается в SQL (stage-11, производительность)
        candidates = list(db.scalars(
            select(Event).where(
                Event.timestamp.between(start, end),
                or_(*conditions),
            )
        ).all())
        related = [e for e in candidates if e.id != event.id]
        qualifying = [e for e in related if check_rule_conditions(rule, e)]
        match_count = len(qualifying) + 1  # входное событие уже проверено
        if match_count < (rule.min_events or 1):
            continue
        confidence = correlation_confidence_for(event, qualifying)
        # выбор правила: наивысший приоритет; при равном приоритете — то,
        # что дало больше связанных событий (детерминированный выбор для демо)
        if (
            best_rule is None
            or (rule.priority, match_count) > (best_rule.priority, best_match_count)
        ):
            best_rule = rule
            best_related = related
            best_confidence = confidence
            best_match_count = match_count

    if best_rule is None:
        return None, [], 0.0
    return best_rule, best_related + [event], best_confidence


def correlation_confidence_for(anchor: Event, evidence: list[Event]) -> float:
    """Средняя доля совпавших признаков среди подтверждающих событий."""
    peers = [event for event in evidence if event.id != anchor.id]
    if not peers:
        return 1.0
    return sum(match_factor_count(anchor, event) for event in peers) / (3 * len(peers))


def formation_evidence(
    rule: CorrelationRule, incident: Incident, anchor_id: int | None
) -> tuple[Event | None, list[Event]]:
    """Доказательства для оценки риска, а не весь контекст инцидента.

    Тайм-аут ограничивает срабатывание правила. Оценка уже созданного
    инцидента опирается на всю историю его связанных событий, удовлетворяющих
    условиям исходного правила и совпадающих с первым срабатыванием.
    """
    qualifying = [
        e for e in incident.events
        if e.asset_id == incident.asset_id and check_rule_conditions(rule, e)
    ]
    if not qualifying:
        return None, []
    if anchor_id is None:
        anchor = min(qualifying, key=lambda e: e.id)  # старые записи, без якоря
    else:
        anchor = next((e for e in qualifying if e.id == anchor_id), None)
        if anchor is None:
            return None, []
    return anchor, [
        e for e in qualifying if e.id == anchor.id or match_factor_count(anchor, e)
    ]


# Only this existing, opt-in rule deliberately adds another rule's event.
_COMPATIBLE_FORMATIONS = {"brute_force_succeeded": "brute_force_attempts"}


def create_or_update_incident(
    db: Session, events, risk_score: int = 0, *,
    trigger: Event | None = None, winner: CorrelationRule | None = None,
) -> Incident:
    incident = None
    if trigger is not None and winner is not None:
        compatible_name = _COMPATIBLE_FORMATIONS.get(winner.name)
        formation = Incident.rule_id == winner.id
        if compatible_name:
            formation = or_(
                formation,
                Incident.rule_id.in_(select(CorrelationRule.id).where(
                    CorrelationRule.name == compatible_name,
                )),
            )
        # Neighboring context is visible, but may not nominate an incident.
        # For a compatible follow-up, require the same actor IP in addition
        # to direct formation evidence and the same protected asset.
        candidates = db.scalars(
            select(Incident)
            .join(incident_events)
            .where(
                incident_events.c.event_id.in_([e.id for e in events]),
                Incident.status != "closed",
                Incident.asset_id == trigger.asset_id,
                formation,
            )
            .order_by((Incident.rule_id == winner.id).desc(), Incident.id)
            # Serialize severity recomputation with an analysis publishing a
            # durable promotion. Read the row again after waiting for the lock.
            .with_for_update(of=Incident, key_share=True)
            .execution_options(populate_existing=True)
        ).unique()
        event_ids = {event.id for event in events}
        for candidate in candidates:
            same_rule = candidate.rule_id == winner.id
            original = winner if same_rule else db.get(CorrelationRule, candidate.rule_id)
            if original is None:
                continue
            anchor_id = (candidate.severity_factors or {}).get("formation_anchor_event_id")
            anchor, evidence = formation_evidence(original, candidate, anchor_id)
            if not anchor or not match_factor_count(anchor, trigger):
                continue
            if not any(peer.id in event_ids for peer in evidence):
                continue
            if not same_rule and (
                not trigger.src_ip or anchor.src_ip != trigger.src_ip
            ):
                continue
            incident = candidate
            break

    if incident is not None:
        linked_ids = {e.id for e in incident.events}
        for e in events:
            if e.id not in linked_ids:
                incident.events.append(e)
        # описание актуализируется под фактическое число событий
        # (stage-12: раньше оставалось от момента создания — расхождение с таймлайном)
        incident.description = (
            f"Инцидент сформирован на основе {len(incident.events)} связанных событий."
        )
        return incident

    first = trigger if trigger is not None else events[0]
    rule = (first.raw_data or {}).get("rule") or {}
    asset_id = first.asset_id
    incident = Incident(
        title=rule.get("description") or first.event_type,
        description=f"Инцидент сформирован на основе {len(events)} связанных событий.",
        severity="low",
        status="new",
        asset_id=asset_id,
        risk_score=risk_score,
        events=list(events),
    )
    db.add(incident)
    db.flush()
    return incident
