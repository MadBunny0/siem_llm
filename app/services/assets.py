"""Определение защищаемого актива по идентичности агента Wazuh."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Asset


def resolve_asset_id(db: Session, agent_name: str | None = None) -> int | None:
    """Вернуть ID только одного актива с точно совпавшим именем агента.

    IP источника описывает участника события, а не защищаемый актив.
    Если имя агента отсутствует или не уникально, привязки нет.
    """
    if not isinstance(agent_name, str) or not agent_name.strip():
        return None

    matches = db.scalars(
        select(Asset.id).where(Asset.name == agent_name).limit(2)
    ).all()
    return matches[0] if len(matches) == 1 else None
