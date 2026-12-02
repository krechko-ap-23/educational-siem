import argparse
import hashlib
from datetime import datetime, timezone

from sqlalchemy import text, select

from app.database import SessionLocal
from app.models import Alert
from app.rule_settings import is_rule_enabled


RULE_ID = "windows_user_created_then_admin_v1"

FIND_SEQUENCES = text("""
WITH raw_events AS (
    SELECT
        e.id,
        e.agent_id,
        a.server_id,
        e.occurred_at,
        e.received_at,
        e.payload->>'event_id' AS event_id,
        e.payload->>'record_id' AS record_id,
        e.payload->>'target_sid' AS target_sid,
        e.payload->>'member_sid' AS member_sid,
        e.payload->>'group_sid' AS group_sid
    FROM events e
    JOIN agents a ON a.id = e.agent_id
    WHERE e.source = 'windows.security'
      AND e.payload->>'log_name' = 'Security'
      AND e.payload->>'provider' =
          'Microsoft-Windows-Security-Auditing'
      AND e.payload->>'synthetic' = 'false'
      AND e.payload->>'normalizer_version' = '1'
      AND (
          (
              e.payload->>'event_id' = '4720'
              AND e.payload->>'event_type' = 'user_created'
          )
          OR
          (
              e.payload->>'event_id' = '4732'
              AND e.payload->>'event_type' = 'group_member_added'
          )
      )
),
ranked_events AS (
    SELECT *,
        row_number() OVER (
            PARTITION BY
                agent_id,
                occurred_at,
                CASE
                    WHEN record_id ~ '^[0-9]+$'
                    THEN record_id
                    ELSE id::text
                END
            ORDER BY received_at, id
        ) AS duplicate_rank
    FROM raw_events
),
hits AS (
    SELECT *
    FROM ranked_events
    WHERE duplicate_rank = 1
),
sequences AS (
    SELECT
        created.server_id,
        created.target_sid AS user_sid,
        created.id AS creation_id,
        added.id AS addition_id,
        added.agent_id AS addition_agent_id,
        added.record_id AS addition_record_id,
        created.occurred_at AS window_start,
        added.occurred_at AS window_end,
        greatest(
            created.received_at,
            added.received_at
        ) AS last_received_at,
        row_number() OVER (
            PARTITION BY added.id
            ORDER BY created.occurred_at DESC, created.id
        ) AS sequence_rank
    FROM hits created
    JOIN hits added
      ON created.server_id = added.server_id
     AND created.target_sid = added.member_sid
     AND added.occurred_at > created.occurred_at
     AND added.occurred_at <=
         created.occurred_at + interval '5 minutes'
    WHERE created.event_id = '4720'
      AND added.event_id = '4732'
      AND added.group_sid = 'S-1-5-32-544'
      AND created.target_sid ~ '^S-1-[0-9]+(-[0-9]+)+$'
)
SELECT *
FROM sequences
WHERE sequence_rank = 1
ORDER BY window_end, server_id
""")


def find_sequences(db, since=None, server_id=None):
    statement = text(
        "SELECT * FROM ("
        + FIND_SEQUENCES.text
        + ") AS detected WHERE TRUE"
        + (
            " AND last_received_at >= :since"
            if since is not None else ""
        )
        + (
            " AND server_id = :server_id"
            if server_id is not None else ""
        )
    )

    params = {}

    if since is not None:
        params["since"] = since

    if server_id is not None:
        params["server_id"] = server_id

    return db.execute(
        statement, params
    ).mappings().all()


def sequence_subject(row):
    record_id = str(row["addition_record_id"] or "")

    if record_id.isdigit():
        identity = (
            f'{row["addition_agent_id"]}|'
            f'{record_id}|'
            f'{row["window_end"].astimezone(timezone.utc).isoformat()}'
        )
    else:
        identity = str(row["addition_id"])

    digest = hashlib.sha256(
        identity.encode("utf-8")
    ).hexdigest()

    return f'sid:{row["user_sid"]}:event:{digest}'


def detect(db, since=None, apply=False, server_id=None):
    if apply and not is_rule_enabled(db, RULE_ID):
        return [], 0

    if apply:
        db.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:rule))"),
            {"rule": RULE_ID},
        )

    rows = find_sequences(
        db,
        since=since,
        server_id=server_id,
    )

    created = 0
    seen = set()

    for row in rows:
        subject = sequence_subject(row)
        key = (row["server_id"], subject)

        if key in seen:
            continue

        seen.add(key)

        if not apply:
            continue

        existing = db.scalar(
            select(Alert.id).where(
                Alert.rule_id == RULE_ID,
                Alert.server_id == row["server_id"],
                Alert.subject_key == subject,
                Alert.synthetic.is_(False),
            )
        )

        if existing is not None:
            continue

        evidence = [
            str(row["creation_id"]),
            str(row["addition_id"]),
        ]

        db.add(Alert(
            rule_id=RULE_ID,
            server_id=row["server_id"],
            subject_key=subject,
            src_ip=None,
            synthetic=False,
            window_start=row["window_start"],
            window_end=row["window_end"],
            event_count=2,
            evidence_ids=evidence,
        ))

        created += 1

    if apply:
        db.flush()

    return rows, created


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--apply", action="store_true"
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
            db.execute(text("SET TRANSACTION READ ONLY"))

        rows, created = detect(
            db,
            since=since,
            apply=args.apply,
        )

        print("Rule:", RULE_ID)
        print("Mode:", "APPLY" if args.apply else "DRY RUN")

        for row in rows:
            print("---")
            print("Server:", row["server_id"])
            print("User SID:", row["user_sid"])
            print("Start:", row["window_start"])
            print("End:", row["window_end"])
            print(
                "Duration:",
                (
                    row["window_end"]
                    - row["window_start"]
                ).total_seconds(),
                "seconds",
            )
            print("Creation event:", row["creation_id"])
            print("Group addition:", row["addition_id"])

        print("Sequences found:", len(rows))
        print("Alerts created:", created)


if __name__ == "__main__":
    main()
