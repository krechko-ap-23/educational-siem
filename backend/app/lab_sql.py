import json

from copy import deepcopy

from sqlalchemy import text

from app.correlation_input import FIXTURE_INPUT
from app.windows_correlate import FIND_FAILURES
from app.windows_sequence_correlate import FIND_SEQUENCES
from app.ssh_real_correlate import FIND_WINDOWS
from app.windows_normalizer import normalize_windows_event


WINDOWS_FAILURE = "windows_failed_login_v1"
SSH_FAILURE = "ssh_real_failed_login_v1"
WINDOWS_SEQUENCE = "windows_user_created_then_admin_v1"

SQL_RULES = {
    WINDOWS_FAILURE,
    SSH_FAILURE,
    WINDOWS_SEQUENCE,
}


def fixture_query(query, **defaults):
    sql = query.text.strip()

    anchor = (
        "FROM events e\n"
        "    JOIN agents a ON a.id = e.agent_id"
    )

    if not sql.startswith("WITH ") or sql.count(anchor) != 1:
        raise RuntimeError("Unexpected correlation query structure")

    sql = sql.replace(anchor, "FROM lab_fixture e", 1)
    sql = sql.replace("a.server_id", "e.server_id")

    if "FROM events " in sql or "JOIN agents " in sql:
        raise RuntimeError("Live event source is not allowed")

    statement = text(
        "WITH lab_fixture AS (\n"
        + FIXTURE_INPUT
        + "\n), "
        + sql[5:]
    )

    return statement.bindparams(**defaults)


WINDOWS_FIXTURE = fixture_query(
    FIND_FAILURES,
    threshold=5,
    window_seconds=300,
    parameters_since=None,
)

SSH_FIXTURE = fixture_query(
    FIND_WINDOWS,
    threshold=5,
    window_seconds=120,
    parameters_since=None,
)

SEQUENCE_FIXTURE = fixture_query(FIND_SEQUENCES)


def evaluate_sql_scenario(db, rule_id, events):
    prepared = deepcopy(events)

    if rule_id == WINDOWS_SEQUENCE:
        for event in prepared:
            event["payload"] = normalize_windows_event(
                event["source"],
                event["payload"],
            )

        query = SEQUENCE_FIXTURE

    elif rule_id == WINDOWS_FAILURE:
        query = WINDOWS_FIXTURE

    elif rule_id == SSH_FAILURE:
        query = SSH_FIXTURE

    else:
        raise ValueError("Unsupported SQL training rule")

    rows = db.execute(
        query,
        {"events": json.dumps(prepared)},
    ).mappings().all()

    windows = []

    for row in rows:
        evidence = (
            [row["creation_id"], row["addition_id"]]
            if rule_id == WINDOWS_SEQUENCE
            else row["evidence_ids"]
        )

        windows.append({
            "server_id": str(row["server_id"]),
            "src_ip": row.get("src_ip"),
            "window_start": row["window_start"].isoformat(),
            "window_end": row["window_end"].isoformat(),
            "event_count": len(evidence),
            "evidence_ids": [
                str(event_id)
                for event_id in evidence
            ],
        })

    return windows
