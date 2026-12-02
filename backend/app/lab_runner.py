import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy.orm import Session

from app.correlate import FIND_FIXTURE_WINDOWS, RULE_ID
from app.models import LabRun


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    offsets: tuple[int, ...]
    ips: tuple[str, ...]
    expected_windows: int


IP_A = "192.0.2.10"
IP_B = "192.0.2.20"

SCENARIOS = {
    scenario.id: scenario
    for scenario in (
        Scenario(
            "ssh_below_threshold",
            "Количество событий ниже порога",
            (0, 15, 30),
            (IP_A,) * 3,
            0,
        ),
        Scenario(
            "ssh_exact_threshold",
            "Достижение порога SSH",
            (0, 30, 60, 90, 120),
            (IP_A,) * 5,
            1,
        ),
        Scenario(
            "ssh_outside_window",
            "События вне временного окна",
            (0, 31, 62, 93, 124),
            (IP_A,) * 5,
            0,
        ),
        Scenario(
            "ssh_split_ips",
            "Ошибки входа с разных IP",
            (0, 10, 20, 30, 40),
            (IP_A, IP_A, IP_A, IP_B, IP_B),
            0,
        ),
    )
}


def build_fixture(scenario: Scenario) -> list[dict]:
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    server_id = str(uuid4())

    return [
        {
            "id": str(uuid4()),
            "server_id": server_id,
            "occurred_at": (
                start + timedelta(seconds=offset)
            ).isoformat(),
            "source": "linux.journald",
            "payload": {
                "event_type": "authentication_failure",
                "service": "ssh",
                "outcome": "failure",
                "synthetic": True,
                "src_ip": ip,
            },
        }
        for offset, ip in zip(
            scenario.offsets,
            scenario.ips,
            strict=True,
        )
    ]


def run_scenario(db: Session, scenario_id: str) -> dict:
    scenario = SCENARIOS[scenario_id]
    events = build_fixture(scenario)

    windows = db.execute(
        FIND_FIXTURE_WINDOWS,
        {"events": json.dumps(events)},
    ).mappings().all()

    return {
        "scenario_id": scenario.id,
        "title": scenario.title,
        "rule_id": RULE_ID,
        "event_count": len(events),
        "expected_windows": scenario.expected_windows,
        "actual_windows": len(windows),
        "passed": len(windows) == scenario.expected_windows,
        "events": events,
        "windows": [
            {
                "server_id": str(row["server_id"]),
                "src_ip": row["src_ip"],
                "window_start": row["window_start"].isoformat(),
                "window_end": row["window_end"].isoformat(),
                "event_count": row["event_count"],
                "evidence_ids": [
                    str(event_id)
                    for event_id in row["evidence_ids"]
                ],
            }
            for row in windows
        ],
    }



def save_scenario_run(
    db: Session,
    scenario_id: str,
    actor: str = "operator",
) -> LabRun:
    result = run_scenario(db, scenario_id)

    run = LabRun(
        scenario_id=result["scenario_id"],
        rule_id=result["rule_id"],
        title=result["title"],
        actor=actor,
        event_count=result["event_count"],
        expected_windows=result["expected_windows"],
        actual_windows=result["actual_windows"],
        details={
            "events": result["events"],
            "windows": result["windows"],
        },
    )

    db.add(run)
    db.flush()

    return run
