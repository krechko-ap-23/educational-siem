from uuid import UUID

from sqlalchemy import select

from app.models import Alert, Event, Agent, Server
from app.rule_catalog import RULES_BY_ID
from app.secret_redaction import redact_secrets


MAX_EVIDENCE = 30

ALLOWED_FIELDS = (
    "event_id",
    "event_type",
    "outcome",
    "service",
    "username",
    "actor_username",
    "target_username",
    "target_sid",
    "member_sid",
    "group_sid",
    "group_name",
    "src_ip",
    "src_port",
    "auth_method",
    "logon_type",
    "process_name",
    "parent_process_name",
    "http_method",
    "status",
    "status_code",
    "url_path",
    "synthetic",
)


class ContextError(ValueError):
    pass


def safe_text(value, limit=200):
    return redact_secrets(str(value))[:limit]


def build_context(db, alert_id):
    alert_id = UUID(str(alert_id))

    alert = db.get(Alert, alert_id)

    if alert is None:
        raise ContextError("Alert not found")

    server = db.get(Server, alert.server_id)

    rule = RULES_BY_ID.get(alert.rule_id)

    evidence_ids = []
    invalid_count = 0

    for value in alert.evidence_ids or []:
        try:
            uid = UUID(str(value))
            if uid not in evidence_ids:
                evidence_ids.append(uid)
        except (ValueError, TypeError):
            invalid_count += 1

    selected_ids = evidence_ids[:MAX_EVIDENCE]

    statement = (
        select(Event)
        .join(Agent, Agent.id == Event.agent_id)
        .where(
            Event.id.in_(selected_ids),
            Agent.server_id == alert.server_id,
        )
        .order_by(Event.occurred_at, Event.id)
    )

    events = db.scalars(statement).all()

    evidence = []

    for index, event in enumerate(events, start=1):
        payload = event.payload or {}

        fields = {}

        for key in ALLOWED_FIELDS:
            value = payload.get(key)

            if isinstance(value, str):
                fields[key] = safe_text(value)

            elif isinstance(value, (int, float, bool)):
                fields[key] = value

        evidence.append({
            "ref": f"E{index}",
            "event_uuid": str(event.id),
            "source": event.source,
            "occurred_at": event.occurred_at.isoformat(),
            "severity": event.severity,
            "fields": fields,
        })

    missing_count = len(selected_ids) - len(events)

    return {
        "alert": {
            "id": str(alert.id),
            "rule_id": alert.rule_id,
            "rule_title": (
                rule.title if rule else alert.rule_id
            ),
            "rule_description": (
                rule.description if rule else None
            ),
            "severity": (
                rule.severity if rule else "unknown"
            ),
            "server": (
                safe_text(server.hostname)
                if server else None
            ),
            "source_ip": alert.src_ip,
            "event_count": alert.event_count,
            "window_start": alert.window_start.isoformat(),
            "window_end": alert.window_end.isoformat(),
            "status": alert.status,
            "synthetic": alert.synthetic,
        },
        "evidence": evidence,
        "coverage": {
            "referenced_events": len(evidence_ids),
            "available_events": len(evidence),
            "missing_events": missing_count,
            "invalid_references": invalid_count,
            "truncated_events": (
                len(evidence_ids) - len(selected_ids)
            ),
        },
    }
