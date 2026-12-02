from app.powershell_process_detection import detect_encoded_process
import argparse
import hashlib
from collections import defaultdict, Counter
from datetime import datetime

from sqlalchemy import select, text, tuple_

from app.database import SessionLocal
from app.models import Event, Agent, Alert
from app.powershell_normalizer import normalize_powershell_event
from app.powershell_assembler import assemble_script_block
from app.powershell_detection import detect_powershell
from app.rule_settings import disabled_rule_ids


LOCK_NAME = "powershell_correlate_v1"


def make_subject(agent_id, block_id):
    identity = f"{agent_id}|{block_id}"

    digest = hashlib.sha256(
        identity.encode("utf-8")
    ).hexdigest()

    return f"powershell:{digest}"


def detect(db, since=None, apply=False, server_id=None):
    if apply:
        db.execute(
            text(
                "SELECT pg_advisory_xact_lock("
                "hashtext(:name))"
            ),
            {"name": LOCK_NAME},
        )

    disabled = disabled_rule_ids(db) if apply else set()

    statement = (
        select(Event, Agent.server_id)
        .join(Agent, Agent.id == Event.agent_id)
        .where(
            Event.source == "windows.powershell",
            Event.payload["event_id"].astext == "4104",
        )
        .order_by(Event.received_at, Event.id)
    )

    if server_id is not None:
        statement = statement.where(
            Agent.server_id == server_id
        )

    if since is not None:
        block_id_expr = (
            Event.payload["event_data"]["ScriptBlockId"]
            .astext
        )

        candidates = (
            select(Event.agent_id, block_id_expr)
            .where(
                Event.source == "windows.powershell",
                Event.payload["event_id"].astext == "4104",
                Event.received_at >= since,
                block_id_expr.is_not(None),
            )
        )

        statement = statement.where(
            tuple_(Event.agent_id, block_id_expr)
            .in_(candidates)
        )

    groups = defaultdict(list)
    statuses = Counter()
    matches = Counter()
    collector_matches = Counter()

    for event, current_server in db.execute(statement):
        payload = normalize_powershell_event(
            event.payload
        )

        if payload.get("event_type") != "powershell_script_block":
            continue

        if payload.get("synthetic") is not False:
            continue

        block_id = payload.get("script_block_id")

        if not block_id:
            continue

        key = (
            current_server,
            event.agent_id,
            block_id,
        )

        groups[key].append(event)

    found = 0
    created = 0
    existing_count = 0

    for key, events in groups.items():
        current_server, agent_id, block_id = key

        last_received = max(
            event.received_at for event in events
        )

        if since is not None and last_received < since:
            continue

        result = assemble_script_block(events)
        statuses[result.status] += 1

        if result.status != "complete":
            continue

        detections = detect_powershell(
            result.script_text
        )

        if not detections:
            continue

        subject = make_subject(agent_id, block_id)

        path = (result.script_path or "").lower()

        is_collector = path.endswith(
            "\\educationalsiem\\collector.ps1"
        )

        evidence = list(result.evidence_ids)
        evidence_set = set(evidence)

        evidence_events = [
            event for event in events
            if str(event.id) in evidence_set
        ]

        window_start = min(
            event.occurred_at
            for event in evidence_events
        )

        window_end = max(
            event.occurred_at
            for event in evidence_events
        )

        for detection in detections:
            if detection.rule_id in disabled:
                continue

            found += 1
            matches[detection.rule_id] += 1

            if is_collector:
                collector_matches[detection.rule_id] += 1

            existing = db.scalar(
                select(Alert.id).where(
                    Alert.rule_id == detection.rule_id,
                    Alert.server_id == current_server,
                    Alert.subject_key == subject,
                    Alert.synthetic.is_(False),
                )
            )

            if existing is not None:
                existing_count += 1
                continue

            if not apply:
                continue

            db.add(Alert(
                rule_id=detection.rule_id,
                server_id=current_server,
                subject_key=subject,
                src_ip=None,
                synthetic=False,
                window_start=window_start,
                window_end=window_end,
                event_count=len(evidence),
                evidence_ids=evidence,
            ))

            created += 1


    process_statement = (
        select(Event, Agent.server_id)
        .join(Agent, Agent.id == Event.agent_id)
        .where(
            Event.source == "windows.security",
            Event.payload["event_id"].astext == "4688",
        )
        .order_by(Event.received_at, Event.id)
    )

    if since is not None:
        process_statement = process_statement.where(
            Event.received_at >= since
        )

    if server_id is not None:
        process_statement = process_statement.where(
            Agent.server_id == server_id
        )

    process_seen = set()

    for event, current_server in db.execute(process_statement):
        if not detect_encoded_process(
            event.source, event.payload
        ):
            continue

        rule_id = "powershell_encoded_command_v1"

        if rule_id in disabled:
            continue

        record_id = str(
            event.payload.get("record_id") or ""
        )

        identity = (
            f"{event.agent_id}|4688|"
            f"{record_id}|{event.occurred_at.isoformat()}"
            if record_id.isdigit()
            else str(event.id)
        )

        subject = "powershell-process:" + hashlib.sha256(
            identity.encode("utf-8")
        ).hexdigest()

        key = (current_server, subject)

        if key in process_seen:
            continue

        process_seen.add(key)

        found += 1
        matches[rule_id] += 1

        existing = db.scalar(
            select(Alert.id).where(
                Alert.rule_id == rule_id,
                Alert.server_id == current_server,
                Alert.subject_key == subject,
                Alert.synthetic.is_(False),
            )
        )

        if existing is not None:
            existing_count += 1
            continue

        if not apply:
            continue

        db.add(Alert(
            rule_id=rule_id,
            server_id=current_server,
            subject_key=subject,
            src_ip=None,
            synthetic=False,
            window_start=event.occurred_at,
            window_end=event.occurred_at,
            event_count=1,
            evidence_ids=[str(event.id)],
        ))

        created += 1

    if apply:
        db.flush()

    return {
        "groups": len(groups),
        "statuses": dict(statuses),
        "matches": dict(matches),
        "collector_matches": dict(collector_matches),
        "found": found,
        "existing": existing_count,
        "created": created,
    }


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
        since = datetime.fromisoformat(
            args.since.replace("Z", "+00:00")
        )

        if since.tzinfo is None:
            parser.error("--since requires timezone")

    if args.apply and since is None:
        parser.error("--apply requires --since")

    with SessionLocal.begin() as db:
        if not args.apply:
            db.execute(
                text("SET TRANSACTION READ ONLY")
            )

        result = detect(
            db,
            since=since,
            apply=args.apply,
        )

        print(
            "Mode:",
            "APPLY" if args.apply else "DRY RUN"
        )

        print("Script blocks:", result["groups"])

        print("\nAssembly statuses:")
        for status, count in result["statuses"].items():
            print(status, count)

        print("\nDetected indicators:")
        for rule, count in result["matches"].items():
            print(rule, count)

        print("\nCollector indicators:")
        for rule, count in result["collector_matches"].items():
            print(rule, count)

        print("\nDetections found:", result["found"])
        print("Existing alerts:", result["existing"])
        print("Alerts created:", result["created"])


if __name__ == "__main__":
    main()
