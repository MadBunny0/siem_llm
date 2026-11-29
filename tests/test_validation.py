import pytest

from app.services.validation import validate_recommendation, ALLOWED_ACTIONS


def test_allowed_actions_low():
    recommendation = {"recommended_action": "monitor"}
    result = validate_recommendation("low", recommendation)
    assert result["approved"] is True
    assert result["action"] == "monitor"


def test_allowed_actions_monitor_critical():
    recommendation = {"recommended_action": "monitor"}
    result = validate_recommendation("critical", recommendation)
    assert result["approved"] is True


def test_allowed_actions_block_ip_high():
    recommendation = {"recommended_action": "block_ip"}
    result = validate_recommendation("high", recommendation)
    assert result["approved"] is True


def test_allowed_actions_disable_account_low():
    recommendation = {"recommended_action": "disable_account"}
    result = validate_recommendation("low", recommendation)
    assert result["approved"] is False
    assert result["action"] == "monitor"
    assert "policy" in result["reason"]


def test_allowed_actions_disable_account_critical():
    recommendation = {"recommended_action": "disable_account"}
    result = validate_recommendation("critical", recommendation)
    assert result["approved"] is True


def test_default_action():
    recommendation = {}
    result = validate_recommendation("medium", recommendation)
    assert result["action"] == "monitor"
    assert result["approved"] is True


def test_allowed_actions_collect_evidence_medium():
    recommendation = {"recommended_action": "collect_evidence"}
    result = validate_recommendation("medium", recommendation)
    assert result["approved"] is True

def test_policy_from_db_overrides_defaults():
    """Политика из БД (validation_policy) переопределяет встроенные дефолты (§3.4, p:103)."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.models import Base, ValidationPolicy
    from app.services.validation import validate_recommendation

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    session.add(ValidationPolicy(severity="low", allowed_actions=["monitor"]))
    session.commit()

    # collect_evidence разрешён по умолчанию, но в БД-политике для low его нет
    result = validate_recommendation(
        "low", {"recommended_action": "collect_evidence"}, db=session
    )
    assert result["approved"] is False
    assert result["action"] == "monitor"
    session.close()
    engine.dispose()


def test_policy_fallback_without_db():
    """Без сессии БД используется встроенная политика (совместимость с тестами)."""
    from app.services.validation import validate_recommendation

    result = validate_recommendation("medium", {"recommended_action": "collect_evidence"})
    assert result["approved"] is True


def test_valid_action_passive_approved_all_levels():
    """valid_action (правка №3) — пассивная рекомендация «разрешённая
    активность»: разрешена политикой на всех уровнях, не требует playbook
    и не требует подтверждения даже на критическом активе."""
    for severity in ("low", "medium", "high", "critical"):
        result = validate_recommendation(
            severity, {"recommended_action": "valid_action"}, playbook_found=False
        )
        assert result["approved"] is True, severity
        assert result["action"] == "valid_action"
        assert result.get("requires_confirmation") is not True


def test_valid_action_no_confirmation_on_critical_asset():
    """Критический актив не переводит valid_action в ожидание подтверждения:
    технического исполнения нет — подтверждать нечего."""
    result = validate_recommendation(
        "critical",
        {"recommended_action": "valid_action"},
        asset_criticality="critical",
        playbook_found=False,
    )
    assert result["approved"] is True
    assert result.get("requires_confirmation") is not True


def test_terminate_vpn_policy_and_confirmation():
    """terminate_vpn (правка «ломать VPN-сессию»): disruptive-действие —
    разрешено на high/critical, ожидает подтверждения на критическом активе,
    заменено на monitor на low."""
    # критический актив без подтверждения: отложено (approved=False + флаг)
    pending = validate_recommendation(
        "critical",
        {"recommended_action": "terminate_vpn"},
        asset_criticality="critical",
        playbook_found=True,
    )
    assert pending["approved"] is False
    assert pending["requires_confirmation"] is True

    # после подтверждения администратора — одобрено
    ok = validate_recommendation(
        "critical",
        {"recommended_action": "terminate_vpn"},
        asset_criticality="critical",
        playbook_found=True,
        admin_confirmed=True,
    )
    assert ok["approved"] is True
    assert ok["action"] == "terminate_vpn"

    high = validate_recommendation(
        "high", {"recommended_action": "terminate_vpn"}, playbook_found=True
    )
    assert high["approved"] is True

    low = validate_recommendation(
        "low", {"recommended_action": "terminate_vpn"}, playbook_found=True
    )
    assert low["approved"] is False
    assert low["action"] == "monitor"
