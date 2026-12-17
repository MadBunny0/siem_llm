"""Atomic deduplication for one alert and its queued analysis."""

import hashlib
import json

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.models import IngestReceipt


def _digest(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode()).hexdigest()


def reserve_alert(db: Session, payload: dict) -> tuple[IngestReceipt, bool, bool]:
    """Return receipt, whether inserted, and whether the same ID conflicts."""
    fingerprint = _digest(payload)
    manager = payload.get("manager")
    manager_name = manager.get("name") if isinstance(manager, dict) else None
    alert_id = payload.get("id")
    # Namespace stable Wazuh alert IDs by their manager. For test inputs
    # without both values use the exact canonical payload, not a time bucket.
    key = "alert:" + _digest([manager_name, str(alert_id)]) if manager_name and alert_id is not None else "body:" + fingerprint
    dialect = db.get_bind().dialect.name
    insert = {"postgresql": pg_insert, "sqlite": sqlite_insert}[dialect]
    statement = (
        insert(IngestReceipt).values(key=key, payload_digest=fingerprint)
        .on_conflict_do_nothing(index_elements=[IngestReceipt.key])
    )
    if dialect == "postgresql":
        # RETURNING produces a key only when this transaction inserted the
        # row; the PostgreSQL driver/ORM result's rowcount is not reliable.
        inserted = db.scalar(statement.returning(IngestReceipt.key)) is not None
    else:
        # Keep SQLite compatibility before 3.35 (which introduced RETURNING).
        inserted = db.execute(statement).rowcount == 1
    receipt = db.get(IngestReceipt, key)
    return receipt, inserted, receipt.payload_digest != fingerprint
