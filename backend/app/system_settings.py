from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.models import SystemSetting


DEFAULT_AGENT_RECENT_MINUTES = 5


def get_agent_recent_minutes(db: Session) -> int:
    setting = db.get(SystemSetting, 1)

    if setting is None:
        return DEFAULT_AGENT_RECENT_MINUTES

    return setting.agent_recent_minutes


def set_agent_recent_minutes(
    db: Session,
    minutes: int,
    *,
    actor: str = "operator",
) -> bool:
    if type(minutes) is not int or not 1 <= minutes <= 60:
        raise ValueError(
            "Monitoring interval must be between 1 and 60 minutes"
        )

    db.execute(
        text(
            "SELECT pg_advisory_xact_lock(hashtext(:key))"
        ),
        {"key": "system-settings"},
    )

    setting = db.get(
        SystemSetting,
        1,
        populate_existing=True,
    )

    previous = (
        setting.agent_recent_minutes
        if setting is not None
        else DEFAULT_AGENT_RECENT_MINUTES
    )

    if previous == minutes:
        return False

    if setting is None:
        setting = SystemSetting(
            id=1,
            agent_recent_minutes=minutes,
            updated_by=actor,
        )
        db.add(setting)

    else:
        setting.agent_recent_minutes = minutes
        setting.updated_by = actor
        setting.updated_at = datetime.now(timezone.utc)

    append_audit(
        db,
        action="settings.monitoring",
        actor=actor,
        target_id="monitoring",
        details={
            "previous_minutes": previous,
            "new_minutes": minutes,
        },
    )

    return True
