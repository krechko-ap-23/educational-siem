import argparse
from uuid import uuid4

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert

from app.database import SessionLocal
from app.models import Alert
from app.rule_settings import (
    is_rule_enabled,
    get_rule_query_parameters,
)


RULE_ID = "windows_failed_login_v1"

FIND_FAILURES = text(r"""
WITH deduplicated AS (
    SELECT DISTINCT ON (
        e.agent_id,
        e.payload->>'record_id'
    )
        e.id,
        a.server_id,
        e.occurred_at,
        lower(btrim(
            e.payload->'event_data'->>'TargetUserName'
        )) AS username,
        lower(coalesce(
            nullif(btrim(
                e.payload->'event_data'->>'TargetDomainName'
            ), ''),
            nullif(btrim(e.payload->>'computer'), ''),
            'unknown'
        )) AS domain_name
    FROM events e
    JOIN agents a ON a.id = e.agent_id
    WHERE e.source = 'windows.security'
      AND (
          CAST(:parameters_since AS timestamptz) IS NULL
          OR e.occurred_at >= CAST(:parameters_since AS timestamptz)
      )
      AND e.payload->>'log_name' = 'Security'
      AND e.payload->>'event_id' = '4625'
      AND e.payload->>'synthetic' IS DISTINCT FROM 'true'
      AND e.payload->>'record_id' ~ '^[0-9]+$'
      AND e.payload->'event_data'->>'LogonType'
          IN ('2', '3', '10', '11')
      AND nullif(btrim(
          e.payload->'event_data'->>'TargetUserName'
      ), '') IS NOT NULL
      AND btrim(
          e.payload->'event_data'->>'TargetUserName'
      ) <> '-'
    ORDER BY
        e.agent_id,
        e.payload->>'record_id',
        e.id
),
failures AS (
    SELECT
        id,
        server_id,
        occurred_at,
        'user:' || domain_name || E'\\' || username
            AS subject_key
    FROM deduplicated
    WHERE length(
        'user:' || domain_name || E'\\' || username
    ) <= 255
),
candidate_windows AS (
SELECT
    anchor.server_id,
    anchor.subject_key,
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
FROM failures anchor
JOIN failures related
  ON related.server_id = anchor.server_id
 AND related.subject_key = anchor.subject_key
 AND related.occurred_at >=
     anchor.occurred_at - (:window_seconds * interval '1 second')
 AND related.occurred_at <= anchor.occurred_at
GROUP BY
    anchor.id,
    anchor.server_id,
    anchor.subject_key,
    anchor.occurred_at
HAVING count(*) >= :threshold
),
ordered_windows AS (
    SELECT
        c.*,
        lag(c.window_end) OVER (
            PARTITION BY c.server_id, c.subject_key
            ORDER BY c.window_end
        ) AS previous_end
    FROM candidate_windows c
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
            PARTITION BY server_id, subject_key
            ORDER BY window_end
            ROWS UNBOUNDED PRECEDING
        ) AS episode
    FROM ordered_windows
),
ranked_windows AS (
    SELECT
        *,
        row_number() OVER (
            PARTITION BY server_id, subject_key, episode
            ORDER BY window_end DESC, event_count DESC
        ) AS row_num
    FROM numbered_windows
)
SELECT
    server_id,
    subject_key,
    window_start,
    window_end,
    event_count,
    evidence_ids
FROM ranked_windows
WHERE row_num = 1
ORDER BY window_end, server_id, subject_key
""").bindparams(threshold=5, window_seconds=300, parameters_since=None)


def run_rule(apply_changes=False):
    with SessionLocal.begin() as db:
        if apply_changes and not is_rule_enabled(db, RULE_ID):
            print("Правило отключено:", RULE_ID)
            return

        # Не допускаем одновременного выполнения правила.
        db.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:rule))"),
            {"rule": RULE_ID},
        )

        windows = db.execute(
            FIND_FAILURES,
            get_rule_query_parameters(db, RULE_ID),
        ).mappings().all()

        print("Правило:", RULE_ID)
        print("Найдено окон:", len(windows))

        if not apply_changes:
            print("Режим: проверка без изменений БД")

            for window in windows[:5]:
                print(
                    window["subject_key"],
                    "событий:",
                    window["event_count"]
                )
            return

        changed = 0

        for window in windows:
            evidence = [
                str(event_id)
                for event_id in window["evidence_ids"]
            ]

            # Ищем уже зарегистрированный инцидент.
            matching = db.scalars(
                select(Alert).where(
                    Alert.rule_id == RULE_ID,
                    Alert.server_id == window["server_id"],
                    Alert.subject_key == window["subject_key"],
                    Alert.synthetic.is_(False),
                    Alert.window_start <= window["window_end"],
                    Alert.window_end >= window["window_start"],
                ).order_by(
                    Alert.window_end.asc()
                ).with_for_update()
            ).all()

            if len(matching) > 1:
                raise RuntimeError(
                    "Найдено несколько пересекающихся "
                    "предупреждений. Требуется проверка."
                )

            if matching:
                alert = matching[0]

                combined = list(dict.fromkeys(
                    alert.evidence_ids + evidence
                ))

                new_start = min(
                    alert.window_start,
                    window["window_start"],
                )

                new_end = max(
                    alert.window_end,
                    window["window_end"],
                )

                if (
                    alert.evidence_ids != combined
                    or alert.window_start != new_start
                    or alert.window_end != new_end
                ):
                    alert.evidence_ids = combined
                    alert.event_count = len(combined)
                    alert.window_start = new_start
                    alert.window_end = new_end
                    changed += 1

                continue

            statement = insert(Alert).values(
                id=uuid4(),
                rule_id=RULE_ID,
                server_id=window["server_id"],
                src_ip=None,
                subject_key=window["subject_key"],
                synthetic=False,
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
                    "event_count":
                        statement.excluded.event_count,
                    "evidence_ids":
                        statement.excluded.evidence_ids,
                },
                where=(
                    Alert.evidence_ids.is_distinct_from(
                        statement.excluded.evidence_ids
                    )
                ),
            ).returning(Alert.id)

            if db.execute(statement).scalar_one_or_none():
                changed += 1

        print("Создано или обновлено:", changed)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Записать предупреждения в PostgreSQL",
    )

    args = parser.parse_args()
    run_rule(apply_changes=args.apply)


if __name__ == "__main__":
    main()
