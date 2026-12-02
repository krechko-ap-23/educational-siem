import argparse

from collections import Counter
from datetime import datetime

from sqlalchemy import select, text

from app.database import SessionLocal
from app.models import Agent, Event, Alert
from app.rule_catalog import NGINX_SECURITY_RULES
from app.nginx_groups import find_nginx_groups

from app.nginx_detection import (
    classify_nginx_event,
    NGINX_ACCESS_DENIED,
    NGINX_SERVER_ERRORS,
    NGINX_WEB_SCAN,
)
from app.rule_settings import disabled_rule_ids


THRESHOLD_RULES = {
    NGINX_ACCESS_DENIED,
    NGINX_SERVER_ERRORS,
    NGINX_WEB_SCAN,
}


def find_groups(db, since=None, server_id=None):
    statement = (
        select(Event, Agent.server_id)
        .join(Agent, Agent.id == Event.agent_id)
        .where(Event.source == "nginx.access")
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

    groups = find_nginx_groups(
        list(db.execute(statement))
    )

    return [
        (key, events)
        for key, events in groups
        if since is None
        or max(e.received_at for e in events) >= since
    ]


def detect(db, since=None, apply=False, server_id=None):

    if apply:
        db.execute(
            text(
                "SELECT pg_advisory_xact_lock("
                "hashtext(:name))"
            ),
            {"name": "nginx_security_correlation_v1"},
        )

    disabled = disabled_rule_ids(db) if apply else set()

    counters = Counter()
    created = 0
    updated = 0

    for key, events in find_groups(
        db, since=since, server_id=server_id
    ):
        target_server_id, rule_id, subject = key

        if rule_id in disabled:
            continue

        counters[rule_id] += 1

        if not apply:
            continue

        evidence = [str(event.id) for event in events]

        existing = db.scalar(
            select(Alert).where(
                Alert.rule_id == rule_id,
                Alert.server_id == target_server_id,
                Alert.subject_key == subject,
                Alert.synthetic.is_(False),
            )
        )

        if existing is not None:
            continue

        if rule_id in THRESHOLD_RULES:
            previous = db.scalars(
                select(Alert).where(
                    Alert.rule_id == rule_id,
                    Alert.server_id == target_server_id,
                    Alert.synthetic.is_(False),
                )
            )

            if any(
                set(evidence).intersection(
                    alert.evidence_ids or []
                )
                for alert in previous
            ):
                continue

        data = classify_nginx_event(
            events[0].source,
            events[0].payload,
        )

        source_ip = (
            None
            if rule_id == NGINX_SERVER_ERRORS
            else data["src_ip"]
        )

        db.add(Alert(
            rule_id=rule_id,
            server_id=target_server_id,
            src_ip=source_ip,
            subject_key=subject,
            synthetic=False,
            window_start=min(
                e.occurred_at for e in events
            ),
            window_end=max(
                e.occurred_at for e in events
            ),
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

    for rule in NGINX_SECURITY_RULES:
        print(f"{rule.id:42} {counters[rule.id]}")

    print("Total groups:", sum(counters.values()))
    print("Alerts created:", created)
    print("Alerts updated:", updated)


if __name__ == "__main__":
    main()
