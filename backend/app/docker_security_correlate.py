import argparse
import hashlib
from collections import Counter
from datetime import datetime

from sqlalchemy import select, text

from app.database import SessionLocal
from app.models import Agent, Event, Alert
from app.rule_catalog import DOCKER_RULES
from app.docker_detection import RESTART_BURST_RULE
from app.docker_groups import find_docker_groups
from app.rule_settings import disabled_rule_ids


def make_subject(group, events):
    event_id = events[0].payload["docker_event_id"]
    identity = f"{group.container_id}|{event_id}"
    digest = hashlib.sha256(identity.encode()).hexdigest()
    return f"docker:{digest}"


def find_groups(db, since=None, server_id=None):
    statement = (
        select(Event, Agent.server_id)
        .join(Agent, Agent.id == Event.agent_id)
        .where(Event.source == "docker.container")
        .where(
            Event.payload.op("->>")("event_type")
            == "container_lifecycle"
        )
        .where(
            Event.payload.op("->>")("synthetic") == "false"
        )
        .order_by(Event.received_at, Event.id)
    )

    if server_id is not None:
        statement = statement.where(
            Agent.server_id == server_id
        )

    rows = list(db.execute(statement))
    events_by_id = {
        str(event.id): event
        for event, _ in rows
    }

    result = []

    for group in find_docker_groups(rows):
        events = [
            events_by_id[event_id]
            for event_id in group.evidence_ids
        ]

        if since is not None and max(
            event.received_at for event in events
        ) < since:
            continue

        result.append((group, events))

    return result


def detect(db, since=None, apply=False, server_id=None):
    if apply:
        db.execute(
            text(
                "SELECT pg_advisory_xact_lock(hashtext(:name))"
            ),
            {"name": "docker_security_correlation_v1"},
        )

    disabled = disabled_rule_ids(db) if apply else set()

    counters = Counter()
    created = 0

    for group, events in find_groups(db, since, server_id):
        rule_id = group.rule_id
        if rule_id in disabled:
            continue

        counters[rule_id] += 1

        if not apply:
            continue

        subject = make_subject(group, events)
        evidence = list(group.evidence_ids)

        existing = db.scalar(
            select(Alert).where(
                Alert.rule_id == rule_id,
                Alert.server_id == group.server_id,
                Alert.subject_key == subject,
                Alert.synthetic.is_(False),
            )
        )

        if existing is not None:
            continue

        if rule_id == RESTART_BURST_RULE:
            previous = db.scalars(
                select(Alert).where(
                    Alert.rule_id == rule_id,
                    Alert.server_id == group.server_id,
                    Alert.synthetic.is_(False),
                    Alert.window_start <= group.window_end,
                    Alert.window_end >= group.window_start,
                )
            )

            if any(
                set(evidence).intersection(
                    alert.evidence_ids or []
                )
                for alert in previous
            ):
                continue

        db.add(Alert(
            rule_id=rule_id,
            server_id=group.server_id,
            src_ip=None,
            subject_key=subject,
            synthetic=False,
            window_start=group.window_start,
            window_end=group.window_end,
            event_count=group.event_count,
            evidence_ids=evidence,
        ))

        created += 1

    if apply:
        db.flush()

    return counters, created, 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--since")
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
        parser.error("--apply requires --since")

    with SessionLocal.begin() as db:
        if not args.apply:
            db.execute(text("SET TRANSACTION READ ONLY"))

        counters, created, updated = detect(
            db, since=since, apply=args.apply
        )

    print("Mode:", "APPLY" if args.apply else "DRY RUN")

    for rule in DOCKER_RULES:
        print(f"{rule.id:45} {counters[rule.id]}")

    print("Total groups:", sum(counters.values()))
    print("Alerts created:", created)
    print("Alerts updated:", updated)


if __name__ == "__main__":
    main()
