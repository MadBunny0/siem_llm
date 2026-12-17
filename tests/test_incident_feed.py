"""SQL-backed incident feed: test the public FastAPI route with disposable PostgreSQL."""

from datetime import datetime, timedelta, timezone

import pytest

from app.models import Asset, Incident, User
from tests.test_routes import API, client


def _incident(id, *, title=None, description=None, severity="low", status="new", **kwargs):
    return Incident(
        id=id, title=title or f"Item {id}", description=description or "",
        severity=severity, status=status, risk_score=0, **kwargs,
    )


def _page(client, **params):
    response = client.get(f"{API}/incidents/page", params=params)
    assert response.status_code == 200
    return response.json()


def test_page_boundaries_order_and_stable_id_tiebreaker(client, db_session):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    db_session.add_all([
        _incident(id_, created_at=now if id_ > 1 else now + timedelta(minutes=1))
        for id_ in range(1, 124)
    ])
    db_session.commit()

    expected = [1] + list(range(123, 1, -1))
    seen = []
    for offset in range(0, 130, 25):
        page = _page(client, limit=25, offset=offset)
        assert page["limit"] == 25 and page["offset"] == offset
        assert page["total"] == 123
        assert page["summary"] == {"total": 123, "active": 123, "high": 0, "critical": 0}
        seen.extend(item["id"] for item in page["items"])
    assert seen == expected
    assert _page(client, offset=250)["items"] == []

    legacy = client.get(f"{API}/incidents").json()
    assert [item["id"] for item in legacy] == expected[:100]
    assert [item["id"] for item in client.get(f"{API}/incidents", params={
        "limit": 5, "offset": 100,
    }).json()] == expected[100:105]


def test_server_filters_change_only_filtered_total(client, db_session):
    db_session.add_all([
        _incident(1, status="closed", severity="critical"),
        _incident(2, status="in_progress", severity="critical"),
        _incident(3, status="new", severity="high"),
        _incident(4, status="closed", severity="high"),
        _incident(5, status="new", severity="low"),
    ])
    db_session.commit()

    params = {"status": "in_progress, new,new", "severity": "critical,high"}
    page = _page(client, limit=1, **params)
    assert page["total"] == 2 and len(page["items"]) == 1
    assert page["summary"] == {"total": 5, "critical": 2, "high": 2, "active": 3}
    second = _page(client, limit=1, offset=1, **params)
    assert {page["items"][0]["id"], second["items"][0]["id"]} == {2, 3}
    assert _page(client, status="closed", severity="low")["total"] == 0


@pytest.mark.parametrize("needle,expected", [
    ("  ALPHA ", [21]), ("remote event", [21]), ("scAN", [21]),
    ("platform", [21]), ("REVIEWER", [21]), ("#21", [21]),
    ("100%_literal", [21]), ("%_", [21]), ("analyst's note", [22]), ("ПЕРЕБОР", [21]), ("#", []),
])
def test_multifield_search_is_literal_and_case_insensitive(client, db_session, needle, expected):
    analyst = User(username="Reviewer-A", password_hash="synthetic", role="analyst")
    asset = Asset(name="Lab Platform", type="server", criticality="low")
    db_session.add_all([
        _incident(
            21, title="Alpha", description="Remote event 100%_literal. Перебор паролей",
            attack_type="Port scan", analyst=analyst, asset=asset,
        ),
        _incident(22, title="Unrelated", description="Remote messages 100ABliteral: analyst's note"),
    ])
    db_session.commit()
    filtered = _page(client, search=needle)
    assert filtered["total"] == len(expected)
    assert [item["id"] for item in filtered["items"]] == expected
    assert filtered["summary"]["total"] == 2


@pytest.mark.parametrize("path,key,value", [
    ("page", "limit", 0), ("page", "limit", 101), ("page", "offset", -1),
    ("page", "status", "missing"), ("page", "severity", "other"),
    ("page", "search", "x" * 201), ("", "limit", 101), ("", "offset", -1),
])
def test_rejects_invalid_page_or_filter_values(client, path, key, value):
    tail = f"/{path}" if path else ""
    response = client.get(f"{API}/incidents{tail}", params={key: value})
    assert response.status_code == 422


def test_empty_feed(client):
    assert _page(client) == {
        "items": [], "total": 0, "limit": 50, "offset": 0,
        "summary": {"total": 0, "critical": 0, "high": 0, "active": 0},
    }


def test_operator_page_keeps_critical_incidents_above_more_recent_low_ones(client, db_session):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    db_session.add_all([
        _incident(1, severity="critical", created_at=now),
        _incident(2, severity="low", created_at=now + timedelta(days=1)),
    ])
    db_session.commit()
    assert [row["id"] for row in _page(client, limit=1)["items"]] == [1]
    assert [row["id"] for row in _page(client, limit=1, offset=1)["items"]] == [2]
