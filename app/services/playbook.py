from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Playbook
from app.services.validation import is_retired_action


def is_retired_playbook(playbook) -> bool:
    actions = playbook.allowed_actions or []
    if isinstance(actions, str):
        actions = [actions]
    return (is_retired_action(playbook.name)
            or any(is_retired_action(a) for a in actions)
            or any(is_retired_action(step.get("action")) for step in (playbook.steps or [])
                   if isinstance(step, dict)))


def load_playbook_by_action(db: Session, action: str) -> Playbook | None:
    """Загрузка сценария реагирования из БД по типу действия."""
    if is_retired_action(action):
        return None
    playbooks = db.scalars(
        select(Playbook).where(Playbook.is_active.is_(True))
    ).all()
    for playbook in playbooks:
        if is_retired_playbook(playbook):
            continue
        allowed_actions = playbook.allowed_actions or []
        if isinstance(allowed_actions, str):
            allowed_actions = [allowed_actions]
        if action in allowed_actions:
            return playbook
    return None
