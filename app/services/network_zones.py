"""Резолв источника активности по справочнику подсетей (правка заказчика №3).

Таблица network_zones (app/models.py, сид в init_db._seed_default_network_zones)
хранит CIDR и назначение подсетей: внутрикорпоративные (легитимная активность —
скрапер, сканер) и внешние. Используется в двух точках: контекст LLM-анализа
(app/services/auto_analysis.py — модель видит зону источника) и карточка
инцидента GET /incidents/{id} (аналитик видит «Источники активности»).

Источник, не найденный в справочнике, трактуется как внешний — SOC-подход
«по умолчанию недоверенный». Благодаря этому реальный атакующий стенда
(алиас 10.174.0.50: сеть ВМ 10.174.0.0/24 сознательно не внесена в
справочник) классифицируется как внешний, и сценарии С1/С2 с block_ip
не меняются.
"""

import ipaddress

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import NetworkZone

# форма записи зоны — общая для «найдено в справочнике» и «внешний по умолчанию»
_EXTERNAL_ZONE = {"zone_type": "external", "zone_name": None, "cidr": None}


def resolve_source_zone(db: Session, ip: str | None) -> dict:
    """Зона одного источника: {src_ip, zone_type, zone_name, cidr}.

    - IP входит в CIDR активной записи справочника → тип/имя этой записи;
    - IP пустой, неразбираемый или в справочнике отсутствует → внешний
      источник (zone_name/cidr = None).
    """
    zone = {"src_ip": ip, **_EXTERNAL_ZONE}
    if not ip:
        return zone
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return zone  # неразбираемое значение — внешний источник
    zones = db.scalars(select(NetworkZone).where(NetworkZone.is_active.is_(True))).all()
    for row in zones:
        try:
            network = ipaddress.ip_network(row.cidr, strict=False)
        except ValueError:
            continue  # кривой cidr в справочнике не роняет резолв остальных
        if addr in network:
            return {
                "src_ip": ip,
                "zone_type": row.zone_type,
                "zone_name": row.name,
                "cidr": row.cidr,
            }
    return zone


def resolve_source_zones(db: Session, src_ips) -> list[dict]:
    """Зоны списка источников без дублей (порядок первого появления)."""
    seen: set[str] = set()
    result = []
    for ip in src_ips:
        if not ip or ip in seen:
            continue
        seen.add(ip)
        result.append(resolve_source_zone(db, ip))
    return result
