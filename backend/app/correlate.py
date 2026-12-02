import argparse
from ipaddress import ip_address
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert

from app.database import SessionLocal
from app.models import Alert
from app.rule_settings import (
    is_rule_enabled,
    get_rule_query_parameters,
)


RULE_ID = "ssh_failed_login_v1"

def _window_query(input_sql: str):
    return text("""
WITH input_events AS (
""" + input_sql + """
), failures AS (
    SELECT
        e.id,
        e.server_id,
        e.occurred_at,
        e.payload->>'src_ip' AS src_ip
    FROM input_events AS e
    WHERE e.source = 'linux.journald'
      AND (
          CAST(:parameters_since AS timestamptz) IS NULL
          OR e.occurred_at >= CAST(:parameters_since AS timestamptz)
      )
      AND e.payload->>'event_type' = 'authentication_failure'
      AND e.payload->>'service' = 'ssh'
      AND e.payload->>'outcome' = 'failure'
      AND e.payload->'synthetic' = 'true'::jsonb
      AND NULLIF(e.payload->>'src_ip', '') IS NOT NULL
)
SELECT
    anchor.server_id,
    anchor.src_ip,
    greatest(
            anchor.occurred_at - (:window_seconds * interval '1 second'),
            CAST(:parameters_since AS timestamptz)
        ) AS window_start,
    anchor.occurred_at AS window_end,
    count(*) AS event_count,
    array_agg(
        related.id ORDER BY related.occurred_at, related.id
    ) AS evidence_ids
FROM failures AS anchor
JOIN failures AS related
  ON related.server_id = anchor.server_id
 AND related.src_ip = anchor.src_ip
 AND related.occurred_at >= anchor.occurred_at - (:window_seconds * interval '1 second')
 AND related.occurred_at <= anchor.occurred_at
GROUP BY anchor.id, anchor.server_id, anchor.src_ip, anchor.occurred_at
HAVING count(*) >= :threshold
ORDER BY window_end, anchor.id
""").bindparams(threshold=5, window_seconds=120, parameters_since=None)


FIND_WINDOWS = _window_query("""
    SELECT e.id, a.server_id, e.occurred_at, e.source, e.payload
    FROM events AS e
    JOIN agents AS a ON a.id = e.agent_id
""")


FIND_FIXTURE_WINDOWS = _window_query("""
    SELECT id, server_id, occurred_at, source, payload
    FROM jsonb_to_recordset(CAST(:events AS jsonb)) AS fixture(
        id uuid,
        server_id uuid,
        occurred_at timestamptz,
        source text,
        payload jsonb
    )
""")


def run_training_rule(server_id: UUID | None = None):
    found = 0
    changed = 0

    with SessionLocal.begin() as db:
        if not is_rule_enabled(db, RULE_ID):
            print("Правило отключено:", RULE_ID)
            return

        query = FIND_WINDOWS
        parameters = get_rule_query_parameters(db, RULE_ID)

        if server_id is not None:
            query = text(
                "SELECT * FROM ("
                + FIND_WINDOWS.text
                + ") AS candidate WHERE server_id = :server_id"
            )
            parameters["server_id"] = server_id

        windows = db.execute(query, parameters).mappings().all()

        for window in windows:
            try:
                source_ip = str(ip_address(window["src_ip"]))
            except ValueError:
                raise RuntimeError(
                    "Некорректный src_ip в событиях; "
                    "изменения оповещений отменены"
                ) from None

            found += 1

            statement = insert(Alert).values(
                id=uuid4(),
                rule_id=RULE_ID,
                server_id=window["server_id"],
                src_ip=source_ip,
                subject_key=f"ip:{source_ip}",
                synthetic=True,
                window_start=window["window_start"],
                window_end=window["window_end"],
                event_count=window["event_count"],
                evidence_ids=[
                    str(event_id)
                    for event_id in window["evidence_ids"]
                ],
            )

            statement = statement.on_conflict_do_update(
                constraint="uq_alerts_rule_window",
                set_={
                    "event_count": statement.excluded.event_count,
                    "evidence_ids": statement.excluded.evidence_ids,
                },
                where=(
                    Alert.evidence_ids.is_distinct_from(
                        statement.excluded.evidence_ids
                    )
                ),
            ).returning(Alert.id)

            alert_id = db.execute(statement).scalar_one_or_none()
            if alert_id is not None:
                changed += 1

    print("Правило:", RULE_ID)
    print("Режим: только учебные события")
    print("Найдено окон:", found)
    print("Создано или обновлено оповещений:", changed)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--training",
        action="store_true",
        required=True,
        help="Обрабатывать только synthetic=true",
    )
    parser.add_argument(
        "--server-id",
        type=UUID,
        help="Обрабатывать события только указанного сервера",
    )
    args = parser.parse_args()
    run_training_rule(server_id=args.server_id)


if __name__ == "__main__":
    main()
