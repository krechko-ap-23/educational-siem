import argparse
import hashlib
from datetime import datetime, timezone

from sqlalchemy import select, text

from app.correlation_input import EVENT_INPUT, FIXTURE_INPUT
from app.database import SessionLocal
from app.models import Alert
from app.rule_settings import is_rule_enabled


RULE_ID = "ssh_failed_then_success_v1"

def _sequence_query(input_sql):
    return text("""
WITH input_events AS (
""" + input_sql + """
),
raw_events AS (
    SELECT
        e.id,
        e.agent_id,
        e.server_id,
        e.source,
        e.occurred_at,
        e.received_at,
        e.payload->>'src_ip' AS src_ip,
        e.payload->>'username' AS username,
        e.payload->>'outcome' AS outcome,
        e.payload->>'record_id' AS record_id,
        e.payload->>'log_name' AS log_name,
        e.payload->>'journal_cursor' AS journal_cursor
    FROM input_events e
    WHERE e.source IN (
        'linux.journald',
        'windows.openssh'
    )
      AND e.payload->>'synthetic' = 'false'
      AND e.payload->>'service' = 'ssh'
      AND (
          (
              e.payload->>'event_type' =
                  'authentication_failure'
              AND e.payload->>'outcome' = 'failure'
          )
          OR
          (
              e.payload->>'event_type' =
                  'authentication_success'
              AND e.payload->>'outcome' = 'success'
          )
      )
      AND NULLIF(btrim(e.payload->>'src_ip'), '') IS NOT NULL
      AND NULLIF(btrim(e.payload->>'username'), '') IS NOT NULL
),
ranked_events AS (
    SELECT *,
        row_number() OVER (
            PARTITION BY
                agent_id,
                source,
                CASE
                    WHEN source = 'windows.openssh'
                     AND record_id ~ '^[0-9]+$'
                     AND log_name IS NOT NULL
                    THEN log_name || ':' || record_id
                         || ':' || occurred_at::text
                    WHEN source = 'linux.journald'
                     AND NULLIF(journal_cursor, '') IS NOT NULL
                    THEN journal_cursor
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
failure_windows AS (
    SELECT
        anchor.id AS anchor_id,
        anchor.server_id,
        anchor.source,
        anchor.src_ip,
        anchor.username,
        min(failure.occurred_at) AS window_start,
        anchor.occurred_at AS failure_end,
        max(failure.received_at) AS failure_received_at,
        count(*) AS failure_count,
        array_agg(
            failure.id
            ORDER BY failure.occurred_at, failure.id
        ) AS failure_ids
    FROM hits anchor
    JOIN hits failure
      ON failure.server_id = anchor.server_id
     AND failure.source = anchor.source
     AND failure.src_ip = anchor.src_ip
     AND failure.username = anchor.username
     AND failure.outcome = 'failure'
     AND failure.occurred_at >=
         anchor.occurred_at - interval '2 minutes'
     AND (failure.occurred_at, failure.id)
         <= (anchor.occurred_at, anchor.id)
    WHERE anchor.outcome = 'failure'
    GROUP BY
        anchor.id,
        anchor.server_id,
        anchor.source,
        anchor.src_ip,
        anchor.username,
        anchor.occurred_at
    HAVING count(*) >= 5
),
sequences AS (
    SELECT
        f.*,
        success.id AS success_id,
        success.occurred_at AS window_end,
        greatest(
            f.failure_received_at,
            success.received_at
        ) AS last_received_at,
        row_number() OVER (
            PARTITION BY success.id
            ORDER BY
                f.failure_end DESC,
                f.failure_count DESC,
                f.anchor_id
        ) AS sequence_rank
    FROM failure_windows f
    JOIN hits success
      ON success.server_id = f.server_id
     AND success.source = f.source
     AND success.src_ip = f.src_ip
     AND success.username = f.username
     AND success.outcome = 'success'
     AND success.occurred_at > f.failure_end
     AND success.occurred_at <=
         f.failure_end + interval '5 minutes'
    WHERE NOT EXISTS (
        SELECT 1
        FROM hits previous_success
        WHERE previous_success.server_id = f.server_id
          AND previous_success.source = f.source
          AND previous_success.src_ip = f.src_ip
          AND previous_success.username = f.username
          AND previous_success.outcome = 'success'
          AND previous_success.occurred_at >= f.window_start
          AND previous_success.occurred_at < success.occurred_at
    )
)
SELECT *
FROM sequences
WHERE sequence_rank = 1
ORDER BY window_end, server_id
""")


FIND_SEQUENCES = _sequence_query(EVENT_INPUT)
FIND_FIXTURE_SEQUENCES = _sequence_query(FIXTURE_INPUT)


def find_sequences(db, since=None, server_id=None):
    query = (
        "SELECT * FROM ("
        + FIND_SEQUENCES.text
        + ") AS detected WHERE TRUE"
    )

    params = {}

    if since is not None:
        query += " AND last_received_at >= :since"
        params["since"] = since

    if server_id is not None:
        query += " AND server_id = :server_id"
        params["server_id"] = server_id

    return db.execute(
        text(query), params
    ).mappings().all()


def subject_key(row):
    identity = str(row["success_id"])

    digest = hashlib.sha256(
        identity.encode("utf-8")
    ).hexdigest()

    return f"ssh-success:{digest}"


def detect(db, since=None, apply=False, server_id=None):
    if apply and not is_rule_enabled(db, RULE_ID):
        return [], 0

    if apply:
        db.execute(
            text(
                "SELECT pg_advisory_xact_lock("
                "hashtext(:rule))"
            ),
            {"rule": RULE_ID},
        )

    rows = find_sequences(
        db,
        since=since,
        server_id=server_id,
    )

    created = 0

    for row in rows:
        if not apply:
            continue

        subject = subject_key(row)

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
            str(event_id)
            for event_id in row["failure_ids"]
        ]

        evidence.append(str(row["success_id"]))

        db.add(Alert(
            rule_id=RULE_ID,
            server_id=row["server_id"],
            subject_key=subject,
            src_ip=row["src_ip"],
            synthetic=False,
            window_start=row["window_start"],
            window_end=row["window_end"],
            event_count=len(evidence),
            evidence_ids=evidence,
        ))

        created += 1

    if apply:
        db.flush()

    return rows, created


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
            print("Source:", row["source"])
            print("Username:", row["username"])
            print("IP:", row["src_ip"])
            print("Failures:", row["failure_count"])
            print("Start:", row["window_start"])
            print("Last failure:", row["failure_end"])
            print("Successful login:", row["window_end"])
            print("Success event:", row["success_id"])

        print("Sequences found:", len(rows))
        print("Alerts created:", created)


if __name__ == "__main__":
    main()
