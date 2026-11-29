"""Справочник подсетей-источников (правка заказчика №3, 2026-11-29).

Резолв src_ip → зона из network_zones: internal (внутрикорпоративная
легитимная активность), external (внешняя/не найденная — «по умолчанию
недоверенный»). Тесты прямые по паттерну test_criticality.py (сервисные
функции без API).
"""

from app.models import NetworkZone
from app.services.network_zones import resolve_source_zone, resolve_source_zones

INTERNAL_CIDR = "10.174.20.0/24"
EXTERNAL_CIDR = "45.139.10.0/24"


def seed_zones(db, *extra):
    db.add(
        NetworkZone(
            cidr=INTERNAL_CIDR,
            name="Внутрикорпоративный скрапер (Web-команда)",
            zone_type="internal",
            owner="Web-команда",
        )
    )
    db.add(
        NetworkZone(
            cidr=EXTERNAL_CIDR,
            name="Внешний сегмент (интернет)",
            zone_type="external",
        )
    )
    for kwargs in extra:
        db.add(NetworkZone(**kwargs))
    db.commit()


def test_internal_subnet_match(db):
    """Внутрикорпоративный источник — по подсети, не по точному IP."""
    seed_zones(db)
    zone = resolve_source_zone(db, "10.174.20.15")
    assert zone["zone_type"] == "internal"
    assert zone["zone_name"] == "Внутрикорпоративный скрапер (Web-команда)"
    assert zone["cidr"] == INTERNAL_CIDR
    assert zone["src_ip"] == "10.174.20.15"


def test_external_zone_entry_match(db):
    """Явная внешняя запись справочника матчится со своим типом/именем."""
    seed_zones(db)
    zone = resolve_source_zone(db, "45.139.10.55")
    assert zone["zone_type"] == "external"
    assert zone["zone_name"] == "Внешний сегмент (интернет)"
    assert zone["cidr"] == EXTERNAL_CIDR


def test_unknown_ip_treated_external(db):
    """Источник вне справочника — внешний (по умолчанию недоверенный).

    10.174.0.50 — алиас атакующего стенда: сеть ВМ сознательно не внесена,
    чтобы сценарии С1/С2 с block_ip не менялись."""
    seed_zones(db)
    zone = resolve_source_zone(db, "10.174.0.50")
    assert zone == {
        "src_ip": "10.174.0.50",
        "zone_type": "external",
        "zone_name": None,
        "cidr": None,
    }


def test_empty_and_unparseable_ip_external(db):
    """Пустое и неразбираемое значение — внешний источник без исключений."""
    seed_zones(db)
    assert resolve_source_zone(db, None)["zone_type"] == "external"
    assert resolve_source_zone(db, "")["zone_type"] == "external"
    assert resolve_source_zone(db, "not-an-ip")["zone_type"] == "external"
    assert resolve_source_zone(db, "not-an-ip")["zone_name"] is None


def test_invalid_cidr_row_ignored(db):
    """Кривой cidr в справочнике не роняет резолв остальных записей."""
    seed_zones(db, {"cidr": "не-подсеть", "name": "битая запись", "zone_type": "internal"})
    assert resolve_source_zone(db, "10.174.20.15")["zone_type"] == "internal"
    assert resolve_source_zone(db, "10.174.99.1")["zone_type"] == "external"


def test_inactive_zone_not_matched(db):
    """Деактивированная запись (is_active=False) не participates в резолве."""
    seed_zones(
        db,
        {
            "cidr": "10.174.30.0/24",
            "name": "Пентест-команда (выведена из активности)",
            "zone_type": "internal",
            "is_active": False,
        },
    )
    assert resolve_source_zone(db, "10.174.30.5")["zone_type"] == "external"


def test_resolve_source_zones_dedup_and_order(db):
    """Список источников: дубли схлопываются, пустые пропускаются,
    порядок первого появления сохраняется."""
    seed_zones(db)
    zones = resolve_source_zones(
        db, ["10.174.20.15", None, "10.174.20.15", "10.174.0.50", "45.139.10.1"]
    )
    assert [z["src_ip"] for z in zones] == ["10.174.20.15", "10.174.0.50", "45.139.10.1"]
    assert [z["zone_type"] for z in zones] == ["internal", "external", "external"]


def test_resolve_source_zones_empty(db):
    assert resolve_source_zones(db, []) == []
    assert resolve_source_zones(db, [None, ""]) == []
