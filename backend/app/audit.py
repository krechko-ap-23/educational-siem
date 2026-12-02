from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models import AuditLog


AUDIT_ACTIONS = {
    "report.alerts": (None, {"row_count", "report_format"}),
    "report.lab": (None, {"row_count", "report_format"}),
    "report.incident": ("alert", {"report_format"}),
    "settings.monitoring": (
        "settings",
        {"previous_minutes", "new_minutes"},
    ),
    "server.register": ("server", set()),
    "agent.register": ("agent", {"server_id"}),
    "agent.state": (
        "agent",
        {"previous_enabled", "new_enabled"},
    ),
    "agent.token": ("agent", {"replaced"}),
    "rule.parameters": (
        "rule",
        {
            "previous_threshold",
            "new_threshold",
            "previous_window_seconds",
            "new_window_seconds",
            "reset",
        },
    ),
    "rule.state": (
        "rule",
        {"previous_enabled", "new_enabled"},
    ),
    "auth.login": (
        None,
        {"reason"},
    ),
    "auth.logout": (
        None,
        set(),
    ),
    "incident.status": (
        "alert",
        {"previous_status", "new_status", "reason"},
    ),
    "lab.run": (
        "lab_run",
        {"scenario_id", "rule_id", "passed", "reason"},
    ),
}

AUDIT_OUTCOMES = {"success", "denied", "error"}


def append_audit(
    db: Session,
    *,
    action: str,
    actor: str = "operator",
    outcome: str = "success",
    target_id=None,
    details: dict | None = None,
) -> AuditLog:
    if action not in AUDIT_ACTIONS:
        raise ValueError("Unknown audit action")

    if outcome not in AUDIT_OUTCOMES:
        raise ValueError("Invalid audit outcome")

    if actor not in {"operator", "anonymous", "api_admin"}:
        raise ValueError("Unknown audit actor")

    target_type, allowed_fields = AUDIT_ACTIONS[action]
    safe_details = dict(details or {})

    if set(safe_details) - allowed_fields:
        raise ValueError("Unexpected audit details")

    entry = AuditLog(
        actor=actor,
        action=action,
        outcome=outcome,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        details=safe_details,
    )

    db.add(entry)
    return entry


def write_audit(**kwargs):
    with SessionLocal.begin() as db:
        append_audit(db, **kwargs)
