from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.models import RuleSetting
from app.rule_catalog import RULES_BY_ID


def disabled_rule_ids(db: Session) -> set[str]:
    return set(db.scalars(
        select(RuleSetting.rule_id).where(
            RuleSetting.enabled.is_(False)
        )
    ).all())


def get_rule_states(db: Session) -> dict[str, bool]:
    disabled = disabled_rule_ids(db)

    return {
        rule_id: rule_id not in disabled
        for rule_id in RULES_BY_ID
    }


def is_rule_enabled(db: Session, rule_id: str) -> bool:
    if rule_id not in RULES_BY_ID:
        raise ValueError("Unknown rule")

    setting = db.get(RuleSetting, rule_id)

    return True if setting is None else setting.enabled


def set_rule_enabled(
    db: Session,
    rule_id: str,
    enabled: bool,
    actor: str = "operator",
) -> bool:
    if rule_id not in RULES_BY_ID:
        raise ValueError("Unknown rule")

    if type(enabled) is not bool:
        raise ValueError("Invalid rule state")

    # Сериализуем одновременные изменения одного правила.
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:name))"),
        {"name": f"rule-settings:{rule_id}"},
    )

    setting = db.get(
        RuleSetting,
        rule_id,
        populate_existing=True,
    )

    previous = True if setting is None else setting.enabled

    if previous == enabled:
        return False

    now = datetime.now(timezone.utc)

    if setting is None:
        setting = RuleSetting(
            rule_id=rule_id,
            enabled=enabled,
            updated_by=actor,
            updated_at=now,
        )
        db.add(setting)

    else:
        setting.enabled = enabled
        setting.updated_by = actor
        setting.updated_at = now

    append_audit(
        db,
        action="rule.state",
        actor=actor,
        target_id=rule_id,
        details={
            "previous_enabled": previous,
            "new_enabled": enabled,
        },
    )

    db.flush()
    return True


DEFAULT_RULE_PARAMETERS = {
    "ssh_failed_login_v1": {
        "threshold": 5,
        "window_seconds": 120,
    },
    "ssh_real_failed_login_v1": {
        "threshold": 5,
        "window_seconds": 120,
    },
    "windows_failed_login_v1": {
        "threshold": 5,
        "window_seconds": 300,
    },
    "nginx_http_404_burst_v1": {
        "threshold": 5,
        "window_seconds": 120,
    },
}


def get_rule_parameters(
    db: Session,
    rule_id: str,
) -> dict[str, int]:
    if rule_id not in DEFAULT_RULE_PARAMETERS:
        raise ValueError("Rule parameters are not configurable")

    setting = db.get(RuleSetting, rule_id)

    if setting is not None and setting.threshold is not None:
        return {
            "threshold": setting.threshold,
            "window_seconds": setting.window_seconds,
        }

    return dict(DEFAULT_RULE_PARAMETERS[rule_id])


def set_rule_parameters(
    db: Session,
    rule_id: str,
    threshold: int | None,
    window_seconds: int | None,
    actor: str = "operator",
) -> bool:
    if rule_id not in DEFAULT_RULE_PARAMETERS:
        raise ValueError("Rule parameters are not configurable")

    defaults = DEFAULT_RULE_PARAMETERS[rule_id]

    if threshold is None and window_seconds is None:
        current = dict(defaults)

    else:
        if (
            type(threshold) is not int
            or type(window_seconds) is not int
            or not 2 <= threshold <= 100
            or not 10 <= window_seconds <= 3600
        ):
            raise ValueError("Invalid rule parameters")

        current = {
            "threshold": threshold,
            "window_seconds": window_seconds,
        }

    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:name))"),
        {"name": f"rule-settings:{rule_id}"},
    )

    setting = db.get(
        RuleSetting,
        rule_id,
        populate_existing=True,
    )

    previous = get_rule_parameters(db, rule_id)

    if previous == current:
        return False

    reset = current == defaults
    now = datetime.now(timezone.utc)

    if setting is None:
        setting = RuleSetting(
            rule_id=rule_id,
            enabled=True,
            updated_by=actor,
            updated_at=now,
        )

        db.add(setting)

    setting.threshold = None if reset else current["threshold"]

    setting.window_seconds = (
        None if reset else current["window_seconds"]
    )

    setting.updated_by = actor
    setting.updated_at = now
    setting.parameters_since = now

    append_audit(
        db,
        action="rule.parameters",
        actor=actor,
        target_id=rule_id,
        details={
            "previous_threshold": previous["threshold"],
            "new_threshold": current["threshold"],
            "previous_window_seconds": previous["window_seconds"],
            "new_window_seconds": current["window_seconds"],
            "reset": reset,
        },
    )

    db.flush()
    return True


def get_rule_query_parameters(
    db: Session,
    rule_id: str,
) -> dict:
    parameters = get_rule_parameters(db, rule_id)
    setting = db.get(RuleSetting, rule_id)

    return {
        **parameters,
        "parameters_since": (
            setting.parameters_since
            if setting is not None
            else None
        ),
    }
