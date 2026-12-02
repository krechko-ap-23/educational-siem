import unittest

from datetime import datetime
from uuid import uuid4

from sqlalchemy import func, select

from app.database import SessionLocal
from app.models import Agent, Alert, Event, Server
from app.lab_runner import SCENARIOS, build_fixture

from app.external_lab import (
    AGENT_NAME,
    GENERATOR,
    export_catalog,
    save_external_run,
)


class ExternalLabTests(unittest.TestCase):

    def test_catalog_export(self):
        catalog = export_catalog()

        self.assertEqual(
            len(catalog["scenarios"]),
            len(SCENARIOS),
        )

        for scenario in catalog["scenarios"]:
            for event in scenario["events"]:
                self.assertIs(
                    event["payload"]["synthetic"],
                    True,
                )

    def test_all_external_scenarios(self):
        with SessionLocal() as db:
            server = Server(hostname=GENERATOR)
            db.add(server)
            db.flush()

            agent = Agent(
                server_id=server.id,
                name=AGENT_NAME,
                is_active=True,
            )

            db.add(agent)
            db.flush()

            for scenario in SCENARIOS.values():
                with self.subTest(scenario=scenario.id):
                    run_id = uuid4()

                    for index, fixture in enumerate(
                        build_fixture(scenario)
                    ):
                        payload = dict(fixture["payload"])

                        payload.update({
                            "synthetic": True,
                            "generator": GENERATOR,
                            "scenario": scenario.id,
                            "run_id": str(run_id),
                            "journal_cursor": (
                                f"external-{run_id}-{index}"
                            ),
                        })

                        db.add(Event(
                            agent_id=agent.id,
                            occurred_at=datetime.fromisoformat(
                                fixture["occurred_at"]
                            ),
                            source=fixture["source"],
                            severity="info",
                            message="External laboratory test",
                            payload=payload,
                        ))

                    db.flush()

                    run = save_external_run(
                        db, agent.id, run_id, scenario.id
                    )

                    self.assertTrue(run.passed)

                    self.assertEqual(
                        run.actual_windows,
                        scenario.expected_windows,
                    )

                    for event in run.details["events"]:
                        self.assertIs(
                            event["payload"]["synthetic"],
                            True,
                        )

            alerts = db.scalar(
                select(func.count())
                .select_from(Alert)
                .where(Alert.server_id == server.id)
            )

            self.assertEqual(alerts, 0)

            db.rollback()

    def test_unknown_agent_rejected(self):
        with SessionLocal() as db:
            with self.assertRaises(ValueError):
                save_external_run(
                    db,
                    uuid4(),
                    uuid4(),
                    "ssh_exact_threshold",
                )


if __name__ == "__main__":
    unittest.main()
