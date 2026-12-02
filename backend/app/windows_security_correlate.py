import argparse
import hashlib
from collections import Counter
from datetime import datetime, timezone

from sqlalchemy import select, text

from app.database import SessionLocal
from app.models import Agent, Event, Alert
from app.rule_catalog import WINDOWS_SIGNATURES
from app.windows_normalizer import normalize_windows_event
from app.rule_settings import disabled_rule_ids


def matching_rules(source, payload):
    if payload.get("synthetic") is not False:
        return []

    raw = {
        key: payload[key]
        for key in (
            "event_id",
            "event_data",
            "provider",
            "log_name",
            "synthetic",
        )
        if key in payload
    }

    normalized = normalize_windows_event(source, raw)

    matched = []

    for rule in WINDOWS_SIGNATURES:
        if source != rule.source:
            continue

        if str(payload.get("event_id")) != str(rule.event_id):
            continue

        if normalized.get("event_type") != rule.event_type:
            continue

        if rule.group_sid is not None:
            if normalized.get("group_sid") != rule.group_sid:
                continue

        matched.append(rule)

    return matched


def event_subject(event):
    payload = event.payload
    record_id = str(payload.get("record_id", ""))
    channel = payload.get("log_name")

    if record_id.isdigit() and channel:
        occurred = event.occurred_at.astimezone(
            timezone.utc
        ).isoformat()

        identity = (
            f"{event.agent_id}|"
            f"{channel}|"
            f"{record_id}|"
            f"{occurred}"
        )
    else:
        identity = str(event.id)

    digest = hashlib.sha256(
        identity.encode("utf-8")
    ).hexdigest()

    return f"event:{digest}"


def detect(db, since=None, apply=False, server_id=None):
    if apply:
        db.execute(
            text(
                "SELECT pg_advisory_xact_lock("
                "hashtext(:name))"
            ),
            {"name": "windows_security_signatures_v1"},
        )

    statement = (
        select(Event, Agent.server_id)
        .join(Agent, Agent.id == Event.agent_id)
        .where(
            Event.source.in_([
                "windows.security",
                "windows.system",
            ])
        )
        .where(
            Event.payload.op("->>")("event_id").in_([
                str(rule.event_id)
                for rule in WINDOWS_SIGNATURES
            ])
        )
        .where(
            Event.payload.op("->>")("synthetic") == "false"
        )
        .order_by(
            Event.occurred_at,
            Event.id,
        )
    )

    if since is not None:
        statement = statement.where(
            Event.received_at >= since
        )

    if server_id is not None:
        statement = statement.where(
            Agent.server_id == server_id
        )

    disabled = disabled_rule_ids(db) if apply else set()

    counters = Counter()
    seen = set()
    created = 0

    for event, target_server_id in db.execute(statement):
        for rule in matching_rules(
            event.source,
            event.payload,
        ):
            if rule.id in disabled:
                continue

            subject = event_subject(event)

            key = (
                rule.id,
                target_server_id,
                subject,
            )

            if key in seen:
                continue

            seen.add(key)
            counters[rule.id] += 1

            if not apply:
                continue

            existing = db.scalar(
                select(Alert.id).where(
                    Alert.rule_id == rule.id,
                    Alert.server_id == target_server_id,
                    Alert.subject_key == subject,
                    Alert.synthetic.is_(False),
                )
            )

            if existing is not None:
                continue

            db.add(Alert(
                rule_id=rule.id,
                server_id=target_server_id,
                src_ip=None,
                subject_key=subject,
                synthetic=False,
                window_start=event.occurred_at,
                window_end=event.occurred_at,
                event_count=1,
                evidence_ids=[str(event.id)],
            ))

            created += 1

    if apply:
        db.flush()

    return counters, created


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--apply",
        action="store_true",
    )

    parser.add_argument(
        "--since",
        help="Process events received since an ISO timestamp",
    )

    args = parser.parse_args()

    since = None

    if args.since:
        since = datetime.fromisoformat(
            args.since.replace("Z", "+00:00")
        )

        if since.tzinfo is None:
            parser.error("--since must include timezone")

    if args.apply and since is None:
        parser.error(
            "--apply requires an explicit --since timestamp"
        )

    with SessionLocal.begin() as db:
        if not args.apply:
            db.execute(
                text("SET TRANSACTION READ ONLY")
            )

        counters, created = detect(
            db,
            since=since,
            apply=args.apply,
        )

    print(
        "Mode:",
        "APPLY" if args.apply else "DRY RUN",
    )

    for rule in WINDOWS_SIGNATURES:
        print(
            f"{rule.id:42} "
            f"{counters[rule.id]}"
        )

    print("Total matches:", sum(counters.values()))
    print("Alerts created:", created)


if __name__ == "__main__":
    main()
