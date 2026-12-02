import argparse
import json

from copy import deepcopy
from uuid import UUID

from sqlalchemy import func, select, text

from app.database import SessionLocal
from app.models import Agent, Event, LabRun, Server

from app.lab_runner import (
    SCENARIOS,
    RULE_ID,
    build_fixture,
    evaluate_scenario,
)


GENERATOR = "kali-training"
AGENT_NAME = "kali-synthetic-generator"


def export_catalog():
    scenarios = []

    for scenario in SCENARIOS.values():
        events = []

        for offset, event in zip(
            scenario.offsets,
            build_fixture(scenario),
            strict=True,
        ):
            payload = deepcopy(event["payload"])
            payload["synthetic"] = True

            events.append({
                "offset_seconds": offset,
                "source": event["source"],
                "payload": payload,
            })

        scenarios.append({
            "id": scenario.id,
            "title": scenario.title,
            "rule_id": scenario.rule_id,
            "method": scenario.method,
            "expected_windows": scenario.expected_windows,
            "events": events,
        })

    return {
        "catalog_version": 1,
        "scenarios": scenarios,
    }


def save_external_run(
    db, agent_id, run_id, scenario_id, actor="local-cli"
):
    if scenario_id not in SCENARIOS:
        raise ValueError("Unknown training scenario")

    scenario = SCENARIOS[scenario_id]

    agent = db.get(Agent, agent_id)

    if agent is None or agent.name != AGENT_NAME:
        raise ValueError("Unknown training agent")

    server = db.get(Server, agent.server_id)

    if server is None or server.hostname != GENERATOR:
        raise ValueError("Unexpected training server")

    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:key))"),
        {
            "key": (
                f"external-lab:{agent_id}:{run_id}:{scenario_id}"
            )
        },
    )

    expected_count = len(scenario.offsets)

    records = db.scalars(
        select(Event)
        .where(
            Event.agent_id == agent_id,
            Event.payload.contains({
                "synthetic": True,
                "generator": GENERATOR,
                "scenario": scenario_id,
                "run_id": str(run_id),
            }),
        )
        .order_by(Event.occurred_at, Event.id)
        .limit(expected_count + 1)
    ).all()

    if len(records) != expected_count:
        raise ValueError(
            f"Expected {expected_count} events, "
            f"received {len(records)}"
        )

    recorded = []

    for event in records:
        if event.source != scenario.source:
            raise ValueError("Unexpected event source")

        if event.payload.get("synthetic") is not True:
            raise ValueError("Non-synthetic event rejected")

        recorded.append({
            "id": str(event.id),
            "agent_id": str(agent.id),
            "server_id": str(server.id),
            "occurred_at": event.occurred_at.isoformat(),
            "received_at": event.received_at.isoformat(),
            "source": event.source,
            "payload": deepcopy(event.payload),
        })

    # Изменяется исключительно временная копия.
    # Исходные события в рабочей БД не изменяются.
    previous = db.scalar(
        select(LabRun)
        .where(
            LabRun.scenario_id == scenario_id,
            LabRun.details.contains({
                "generator": GENERATOR,
                "agent_id": str(agent_id),
                "run_id": str(run_id),
            }),
        )
        .order_by(LabRun.created_at.desc(), LabRun.id.desc())
        .limit(1)
    )

    if previous is not None:
        return previous

    evaluation_events = deepcopy(recorded)

    for event in evaluation_events:
        event["payload"]["synthetic"] = (
            scenario.rule_id == RULE_ID
        )

    result = evaluate_scenario(
        db, scenario, evaluation_events
    )

    run = LabRun(
        scenario_id=scenario.id,
        rule_id=scenario.rule_id,
        title="Kali: " + scenario.title,
        actor=actor,
        event_count=len(recorded),
        expected_windows=scenario.expected_windows,
        actual_windows=result["actual_windows"],
        details={
            "generator": GENERATOR,
            "agent_id": str(agent_id),
            "run_id": str(run_id),
            "events": recorded,
            "windows": result["windows"],
        },
    )

    db.add(run)
    db.flush()

    return run


def list_external_runs(db, page=1, page_size=25):
    run_id = Event.payload["run_id"].astext
    scenario_id = Event.payload["scenario"].astext

    groups = (
        select(
            Agent.id.label("agent_id"),
            run_id.label("run_id"),
            scenario_id.label("scenario_id"),
            func.count().label("received"),
            func.max(Event.received_at).label("last_received"),
        )
        .select_from(Event)
        .join(Agent, Agent.id == Event.agent_id)
        .join(Server, Server.id == Agent.server_id)
        .where(
            Agent.name == AGENT_NAME,
            Server.hostname == GENERATOR,
            Event.payload.contains({
                "synthetic": True,
                "generator": GENERATOR,
            }),
            scenario_id.in_(list(SCENARIOS)),
            run_id.op("~")(
                r"^[0-9a-f]{8}-[0-9a-f]{4}-"
                r"[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
            ),
        )
        .group_by(Agent.id, run_id, scenario_id)
        .subquery()
    )

    total = db.scalar(
        select(func.count()).select_from(groups)
    ) or 0

    page_count = max(
        1, (total + page_size - 1) // page_size
    )

    page = max(1, min(page, page_count))

    rows = db.execute(
        select(groups)
        .order_by(
            groups.c.last_received.desc(),
            groups.c.run_id.desc(),
            groups.c.agent_id,
        )
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).mappings().all()

    results = {}

    if rows:
        previous = db.scalars(
            select(LabRun)
            .where(
                LabRun.details.contains({
                    "generator": GENERATOR,
                }),
                LabRun.details["run_id"].astext.in_(
                    [row["run_id"] for row in rows]
                ),
            )
            .order_by(
                LabRun.created_at.desc(),
                LabRun.id.desc(),
            )
        ).all()

        for run in previous:
            key = (
                run.details.get("agent_id"),
                run.details.get("run_id"),
                run.scenario_id,
            )

            results.setdefault(key, run)

    items = []

    for row in rows:
        scenario = SCENARIOS[row["scenario_id"]]

        key = (
            str(row["agent_id"]),
            row["run_id"],
            scenario.id,
        )

        expected_events = len(scenario.offsets)

        items.append({
            **dict(row),
            "title": scenario.title,
            "rule_id": scenario.rule_id,
            "source": scenario.source,
            "expected_events": expected_events,
            "expected_windows": scenario.expected_windows,
            "ready": row["received"] == expected_events,
            "result": results.get(key),
        })

    return {
        "items": items,
        "total": total,
        "page": page,
        "page_count": page_count,
    }


def main():
    parser = argparse.ArgumentParser(
        description="External SIEM laboratory"
    )

    commands = parser.add_subparsers(
        dest="command", required=True
    )

    commands.add_parser("export")

    check = commands.add_parser("check")

    check.add_argument(
        "--agent-id", type=UUID, required=True
    )

    check.add_argument(
        "--run-id", type=UUID, required=True
    )

    check.add_argument(
        "--scenario",
        choices=SCENARIOS,
        required=True,
    )

    args = parser.parse_args()

    if args.command == "export":
        print(json.dumps(
            export_catalog(),
            ensure_ascii=False,
            indent=2,
        ))
        return

    try:
        with SessionLocal.begin() as db:
            run = save_external_run(
                db,
                args.agent_id,
                args.run_id,
                args.scenario,
            )

            result = {
                "scenario": run.scenario_id,
                "rule": run.rule_id,
                "events": run.event_count,
                "expected": run.expected_windows,
                "actual": run.actual_windows,
                "result": "PASS" if run.passed else "FAIL",
                "lab_run_id": str(run.id),
            }

    except ValueError as error:
        raise SystemExit(str(error))

    print(json.dumps(
        result,
        ensure_ascii=False,
        indent=2,
    ))

    if result["result"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
