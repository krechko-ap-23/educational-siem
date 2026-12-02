import json
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy.orm import Session

from app.correlate import FIND_FIXTURE_WINDOWS, RULE_ID
from app.nginx_correlate import (
    FIND_FIXTURE_WINDOWS as NGINX_WINDOWS,
    RULE_ID as NGINX_RULE,
)
from app.ssh_sequence_correlate import (
    FIND_FIXTURE_SEQUENCES,
    RULE_ID as SEQUENCE_RULE,
)
from app.windows_security_correlate import matching_rules
from app.models import LabRun
from app.lab_more_scenarios import extra_scenarios
from app.lab_all_scenarios import (
    all_extra_scenarios,
    prepare_fixture_payload,
)
from app.lab_python import (
    PYTHON_RULES,
    evaluate_python_scenario,
)
from app.lab_sql import SQL_RULES, evaluate_sql_scenario


WINDOWS_RULE = "windows_user_created_v1"
IP_A = "192.0.2.10"
IP_B = "192.0.2.20"


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    offsets: tuple[int, ...]
    ips: tuple[str, ...]
    expected_windows: int
    rule_id: str = RULE_ID
    method: str = "threshold"
    source: str = "linux.journald"
    values: tuple = ()
    payloads: tuple = ()


SCENARIOS = {
    scenario.id: scenario
    for scenario in (
        Scenario(
            "ssh_below_threshold",
            "Количество событий ниже порога",
            (0, 15, 30), (IP_A,) * 3, 0,
        ),
        Scenario(
            "ssh_exact_threshold",
            "Достижение порога SSH",
            (0, 30, 60, 90, 120), (IP_A,) * 5, 1,
        ),
        Scenario(
            "ssh_outside_window",
            "События вне временного окна",
            (0, 31, 62, 93, 124), (IP_A,) * 5, 0,
        ),
        Scenario(
            "ssh_split_ips",
            "Ошибки входа с разных IP",
            (0, 10, 20, 30, 40),
            (IP_A, IP_A, IP_A, IP_B, IP_B), 0,
        ),
        Scenario(
            "windows_user_created",
            "Windows: создание учётной записи",
            (0,), (IP_A,), 1,
            WINDOWS_RULE, "signature", "windows.security",
            (4720,),
        ),
        Scenario(
            "windows_normal_login",
            "Windows: обычный успешный вход",
            (0,), (IP_A,), 0,
            WINDOWS_RULE, "signature", "windows.security",
            (4624,),
        ),
        Scenario(
            "nginx_exact_threshold",
            "Nginx: достижение порога ошибок 404",
            (0, 30, 60, 90, 120), (IP_A,) * 5, 1,
            NGINX_RULE, "threshold", "nginx.access",
            (404, 404, 404, 404, 404),
        ),
        Scenario(
            "nginx_mixed_statuses",
            "Nginx: недостаточно ошибок 404",
            (0, 30, 60, 90, 120), (IP_A,) * 5, 0,
            NGINX_RULE, "threshold", "nginx.access",
            (404, 404, 404, 404, 200),
        ),
        Scenario(
            "ssh_sequence_detected",
            "SSH: отказы и последующий успешный вход",
            (0, 20, 40, 60, 80, 100), (IP_A,) * 6, 1,
            SEQUENCE_RULE, "sequence", "linux.journald",
            ("failure",) * 5 + ("success",),
        ),
        Scenario(
            "ssh_sequence_expired",
            "SSH: успешный вход вне окна последовательности",
            (0, 20, 40, 60, 80, 381), (IP_A,) * 6, 0,
            SEQUENCE_RULE, "sequence", "linux.journald",
            ("failure",) * 5 + ("success",),
        ),
    )
}


SCENARIOS.update(extra_scenarios(Scenario))
SCENARIOS.update(all_extra_scenarios(Scenario))


def build_fixture(scenario):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    server_id = str(uuid4())
    agent_id = str(uuid4())
    events = []

    for index, (offset, ip) in enumerate(
        zip(scenario.offsets, scenario.ips, strict=True)
    ):
        occurred = (start + timedelta(seconds=offset)).isoformat()

        if scenario.payloads:
            payload = deepcopy(scenario.payloads[index])

        elif scenario.rule_id == WINDOWS_RULE:
            payload = {
                "event_id": scenario.values[index],
                "record_id": index + 1,
                "provider": "Microsoft-Windows-Security-Auditing",
                "log_name": "Security",
                "synthetic": False,
                "event_data": {
                    "TargetUserName": "lab-user",
                    "TargetDomainName": "LAB",
                    "TargetSid": "S-1-5-21-100-200-300-1001",
                    "TargetUserSid": "S-1-5-21-100-200-300-1001",
                },
            }

        elif scenario.rule_id == NGINX_RULE:
            payload = {
                "status_code": scenario.values[index],
                "src_ip": ip,
                "synthetic": False,
                "method": "GET",
                "path": f"/lab/resource-{index}",
            }

        else:
            outcome = (
                scenario.values[index]
                if scenario.rule_id == SEQUENCE_RULE
                else "failure"
            )

            payload = {
                "event_type": f"authentication_{outcome}",
                "service": "ssh",
                "outcome": outcome,
                "synthetic": scenario.rule_id == RULE_ID,
                "src_ip": ip,
                "username": "lab-user",
            }

        payload = prepare_fixture_payload(
            scenario.source,
            payload,
            occurred,
            agent_id,
            index,
        )

        events.append({
            "id": str(uuid4()),
            "agent_id": agent_id,
            "server_id": server_id,
            "occurred_at": occurred,
            "received_at": occurred,
            "source": scenario.source,
            "payload": payload,
        })

    return events


def serialize_window(row, evidence_ids=None):
    if evidence_ids is None:
        evidence_ids = row["evidence_ids"]

    return {
        "server_id": str(row["server_id"]),
        "src_ip": row["src_ip"],
        "window_start": row["window_start"].isoformat(),
        "window_end": row["window_end"].isoformat(),
        "event_count": len(evidence_ids),
        "evidence_ids": [str(item) for item in evidence_ids],
    }


def run_scenario(db, scenario_id):
    scenario = SCENARIOS[scenario_id]
    return evaluate_scenario(
        db, scenario, build_fixture(scenario)
    )


def evaluate_scenario(db, scenario, events):
    params = {"events": json.dumps(events)}
    windows = []

    if scenario.rule_id in PYTHON_RULES:
        windows = evaluate_python_scenario(
            scenario.rule_id, events
        )

    elif scenario.rule_id in SQL_RULES:
        windows = evaluate_sql_scenario(
            db, scenario.rule_id, events
        )

    elif scenario.rule_id == WINDOWS_RULE:
        for event in events:
            matched = matching_rules(
                event["source"], event["payload"]
            )

            if any(rule.id == scenario.rule_id for rule in matched):
                windows.append({
                    "server_id": event["server_id"],
                    "src_ip": None,
                    "window_start": event["occurred_at"],
                    "window_end": event["occurred_at"],
                    "event_count": 1,
                    "evidence_ids": [event["id"]],
                })

    elif scenario.rule_id == SEQUENCE_RULE:
        rows = db.execute(
            FIND_FIXTURE_SEQUENCES, params
        ).mappings().all()

        for row in rows:
            evidence = list(row["failure_ids"]) + [row["success_id"]]
            windows.append(serialize_window(row, evidence))

    else:
        query = (
            NGINX_WINDOWS
            if scenario.rule_id == NGINX_RULE
            else FIND_FIXTURE_WINDOWS
        )

        rows = db.execute(query, params).mappings().all()
        windows = [serialize_window(row) for row in rows]

    return {
        "scenario_id": scenario.id,
        "title": scenario.title,
        "rule_id": scenario.rule_id,
        "event_count": len(events),
        "expected_windows": scenario.expected_windows,
        "actual_windows": len(windows),
        "passed": len(windows) == scenario.expected_windows,
        "events": events,
        "windows": windows,
    }


def save_scenario_run(
    db: Session, scenario_id: str, actor: str = "operator"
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
