import argparse
import hashlib
import json
import re

from collections import Counter
from datetime import datetime

from sqlalchemy import select, text

from app.database import SessionLocal
from app.models import Agent, Event, Alert
from app.rule_catalog import LINUX_AUDIT_RULES
from app.linux_audit_detection import (
    AUDIT_SIGNATURES,
    matching_rules,
)
from app.rule_settings import disabled_rule_ids


WINDOW_SECONDS = 10


def event_identity(event):
    audit_id = event.payload.get("audit_id")

    if (
        isinstance(audit_id, str)
        and re.fullmatch(r"\d+(?:\.\d+)?:\d+", audit_id)
    ):
        return f"{event.agent_id}|{audit_id}"

    return str(event.id)


def event_subject(event):
    payload = event.payload

    pid = str(payload.get("pid") or "")
    program = payload.get("program")
    username = payload.get("username")
    executable = payload.get("executable")

    if (
        re.fullmatch(r"[1-9][0-9]{0,9}", pid)
        and isinstance(program, str)
        and program
        and isinstance(username, str)
        and username
    ):
        bucket = (
            int(event.occurred_at.timestamp())
            // WINDOW_SECONDS
        )

        identity = [
            "process",
            str(event.agent_id),
            payload.get("audit_key"),
            pid,
            program,
            executable,
            username,
            bucket,
        ]

    else:
        identity = ["event", event_identity(event)]

    digest = hashlib.sha256(
        json.dumps(
            identity,
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()

    return f"audit:{digest}"


def find_groups(db, since=None, server_id=None):
    statement = (
        select(Event, Agent.server_id)
        .join(Agent, Agent.id == Event.agent_id)
        .where(Event.source == "linux.auditd")
        .where(
            Event.payload.op("->>")("audit_key")
            .in_(list(AUDIT_SIGNATURES))
        )
        .where(
            Event.payload.op("->>")("synthetic") == "false"
        )
        .order_by(
            Event.received_at,
            Event.id,
        )
    )

    if server_id is not None:
        statement = statement.where(
            Agent.server_id == server_id
        )

    groups = {}
    seen = set()

    for event, target_server_id in db.execute(statement):
        for rule in matching_rules(
            event.source,
            event.payload,
        ):
            identity = (
                target_server_id,
                rule.id,
                event_identity(event),
            )

            if identity in seen:
                continue

            seen.add(identity)

            subject = event_subject(event)

            key = (
                target_server_id,
                rule.id,
                subject,
            )

            groups.setdefault(key, []).append(event)

    result = []

    for key, events in groups.items():
        last_received = max(
            event.received_at for event in events
        )

        if since is not None and last_received < since:
            continue

        events.sort(
            key=lambda event: (
                event.occurred_at,
                str(event.id),
            )
        )

        result.append((key, events))

    return result


def detect(db, since=None, apply=False, server_id=None):
    if apply:
        db.execute(
            text(
                "SELECT pg_advisory_xact_lock("
                "hashtext(:name))"
            ),
            {"name": "linux_audit_signatures_v1"},
        )

    disabled = disabled_rule_ids(db) if apply else set()

    counters = Counter()
    created = 0
    updated = 0

    groups = find_groups(
        db,
        since=since,
        server_id=server_id,
    )

    for key, events in groups:
        target_server_id, rule_id, subject = key

        if rule_id in disabled:
            continue

        counters[rule_id] += 1

        if not apply:
            continue

        evidence = [
            str(event.id)
            for event in events
        ]

        existing = db.scalar(
            select(Alert).where(
                Alert.rule_id == rule_id,
                Alert.server_id == target_server_id,
                Alert.subject_key == subject,
                Alert.synthetic.is_(False),
            )
        )

        if existing is not None:
            previous = list(existing.evidence_ids or [])

            if set(evidence).issubset(set(previous)):
                continue

            merged = list(dict.fromkeys(
                evidence + previous
            ))

            existing.evidence_ids = merged
            existing.event_count = len(merged)

            existing.window_start = min(
                existing.window_start,
                events[0].occurred_at,
            )

            existing.window_end = max(
                existing.window_end,
                events[-1].occurred_at,
            )

            updated += 1
            continue

        db.add(Alert(
            rule_id=rule_id,
            server_id=target_server_id,
            src_ip=None,
            subject_key=subject,
            synthetic=False,
            window_start=events[0].occurred_at,
            window_end=events[-1].occurred_at,
            event_count=len(evidence),
            evidence_ids=evidence,
        ))

        created += 1

    if apply:
        db.flush()

    return counters, created, updated


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--apply",
        action="store_true",
    )

    parser.add_argument(
        "--since",
        help="Process groups with recent received events",
    )

    args = parser.parse_args()
    since = None

    if args.since:
        try:
            since = datetime.fromisoformat(
                args.since.replace("Z", "+00:00")
            )
        except ValueError:
            parser.error("Invalid --since timestamp")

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

        counters, created, updated = detect(
            db,
            since=since,
            apply=args.apply,
        )

    print(
        "Mode:",
        "APPLY" if args.apply else "DRY RUN",
    )

    for rule in LINUX_AUDIT_RULES:
        print(f"{rule.id:42} {counters[rule.id]}")

    print("Total groups:", sum(counters.values()))
    print("Alerts created:", created)
    print("Alerts updated:", updated)


if __name__ == "__main__":
    main()
