from ipaddress import ip_address

from sqlalchemy import text

from app.correlation_input import EVENT_INPUT, FIXTURE_INPUT
from app.database import SessionLocal
from app.rule_settings import (
    is_rule_enabled,
    get_rule_query_parameters,
)


RULE_ID = "nginx_http_404_burst_v1"

def _window_query(input_sql):
    return text("""
WITH input_events AS (
""" + input_sql + """
),
hits AS (
    SELECT
        e.id,
        e.server_id,
        e.occurred_at,
        e.payload->>'src_ip' AS src_ip
    FROM input_events e
    WHERE e.source = 'nginx.access'
      AND (
          CAST(:parameters_since AS timestamptz) IS NULL
          OR e.occurred_at >= CAST(:parameters_since AS timestamptz)
      )
      AND e.payload->>'status_code' = '404'
      AND e.payload->>'synthetic' IS DISTINCT FROM 'true'
      AND NULLIF(btrim(e.payload->>'src_ip'), '') IS NOT NULL
),
candidate_windows AS (
    SELECT
        anchor.id AS anchor_id,
        anchor.server_id,
        anchor.src_ip,
        greatest(
            anchor.occurred_at - (:window_seconds * interval '1 second'),
            CAST(:parameters_since AS timestamptz)
        )
            AS window_start,
        anchor.occurred_at AS window_end,
        count(*) AS event_count,
        array_agg(
            related.id
            ORDER BY related.occurred_at, related.id
        ) AS evidence_ids
    FROM hits anchor
    JOIN hits related
      ON related.server_id = anchor.server_id
     AND related.src_ip = anchor.src_ip
     AND related.occurred_at >=
         anchor.occurred_at - (:window_seconds * interval '1 second')
     AND (related.occurred_at, related.id) <=
         (anchor.occurred_at, anchor.id)
    GROUP BY
        anchor.id,
        anchor.server_id,
        anchor.src_ip,
        anchor.occurred_at
    HAVING count(*) >= :threshold
),
ordered_windows AS (
    SELECT
        *,
        lag(window_end) OVER (
            PARTITION BY server_id, src_ip
            ORDER BY window_end, anchor_id
        ) AS previous_end
    FROM candidate_windows
),
numbered_windows AS (
    SELECT
        *,
        sum(
            CASE
                WHEN previous_end IS NULL
                  OR window_start > previous_end
                THEN 1
                ELSE 0
            END
        ) OVER (
            PARTITION BY server_id, src_ip
            ORDER BY window_end, anchor_id
            ROWS UNBOUNDED PRECEDING
        ) AS episode
    FROM ordered_windows
),
ranked_windows AS (
    SELECT
        *,
        row_number() OVER (
            PARTITION BY server_id, src_ip, episode
            ORDER BY window_end DESC, event_count DESC, anchor_id DESC
        ) AS row_num
    FROM numbered_windows
)
SELECT
    server_id,
    src_ip,
    window_start,
    window_end,
    event_count,
    evidence_ids
FROM ranked_windows
WHERE row_num = 1
ORDER BY window_end, server_id, src_ip
""").bindparams(threshold=5, window_seconds=120, parameters_since=None)


FIND_WINDOWS = _window_query(EVENT_INPUT)
FIND_FIXTURE_WINDOWS = _window_query(FIXTURE_INPUT)


def run_rule():
    with SessionLocal() as db:
        windows = db.execute(
            FIND_WINDOWS,
            get_rule_query_parameters(db, RULE_ID),
        ).mappings().all()

        print("Правило:", RULE_ID)
        print("Режим: проверка без изменений БД")
        print("Найдено эпизодов:", len(windows))

        for window in windows:
            source_ip = str(ip_address(window["src_ip"]))

            print("---")
            print("IP:", source_ip)
            print("Server ID:", window["server_id"])
            print("Событий:", window["event_count"])
            print("Начало окна:", window["window_start"])
            print("Конец окна:", window["window_end"])
            print("Доказательств:", len(window["evidence_ids"]))


def apply_rule():
    from uuid import uuid4
    from sqlalchemy import select
    from app.models import Alert

    changed = 0

    with SessionLocal.begin() as db:
        if not is_rule_enabled(db, RULE_ID):
            print("Правило отключено:", RULE_ID)
            return

        db.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:rule))"),
            {"rule": RULE_ID},
        )

        windows = db.execute(
            FIND_WINDOWS,
            get_rule_query_parameters(db, RULE_ID),
        ).mappings().all()

        for window in windows:
            source_ip = str(ip_address(window["src_ip"]))
            subject = f"ip:{source_ip}"
            evidence = [
                str(value) for value in window["evidence_ids"]
            ]

            matching = db.scalars(
                select(Alert).where(
                    Alert.rule_id == RULE_ID,
                    Alert.server_id == window["server_id"],
                    Alert.subject_key == subject,
                    Alert.synthetic.is_(False),
                    Alert.window_start <= window["window_end"],
                    Alert.window_end >= window["window_start"],
                ).order_by(
                    Alert.window_end.asc()
                ).with_for_update()
            ).all()

            if len(matching) > 1:
                raise RuntimeError(
                    "Несколько пересекающихся оповещений: "
                    "требуется проверка"
                )

            if matching:
                alert = matching[0]

                combined = list(dict.fromkeys(
                    alert.evidence_ids + evidence
                ))

                start = min(
                    alert.window_start,
                    window["window_start"],
                )
                end = max(
                    alert.window_end,
                    window["window_end"],
                )

                if (
                    alert.evidence_ids != combined
                    or alert.window_start != start
                    or alert.window_end != end
                ):
                    alert.evidence_ids = combined
                    alert.event_count = len(combined)
                    alert.window_start = start
                    alert.window_end = end
                    changed += 1

                continue

            db.add(Alert(
                id=uuid4(),
                rule_id=RULE_ID,
                server_id=window["server_id"],
                src_ip=source_ip,
                subject_key=subject,
                synthetic=False,
                window_start=window["window_start"],
                window_end=window["window_end"],
                event_count=len(evidence),
                evidence_ids=evidence,
            ))

            db.flush()
            changed += 1

    print("Правило:", RULE_ID)
    print("Создано или обновлено:", changed)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Сохранить оповещения в PostgreSQL",
    )

    args = parser.parse_args()

    if args.apply:
        apply_rule()
    else:
        run_rule()

