import hashlib
import secrets
import unittest

from asgi_client import ASGIClient
from sqlalchemy import delete, func, select

from app.main import app
from app.database import SessionLocal
from app.models import Agent, Alert, Event, LabRun, Server

from app.external_lab import (
    AGENT_NAME,
    GENERATOR,
    export_catalog,
    save_external_run,
)

from app.event_generator import build_batch


class ExternalIngestTests(unittest.TestCase):

    def test_all_scenarios_through_api(self):
        token = (
            "siem_agent_"
            + secrets.token_urlsafe(32)
        )

        with SessionLocal.begin() as db:
            server = Server(hostname=GENERATOR)

            db.add(server)
            db.flush()

            agent = Agent(
                server_id=server.id,
                name=AGENT_NAME,
                is_active=True,
                token_hash=hashlib.sha256(
                    token.encode()
                ).hexdigest(),
            )

            db.add(agent)
            db.flush()

            server_id = server.id
            agent_id = agent.id

        try:
            with ASGIClient(app) as client:
                for scenario in export_catalog()["scenarios"]:
                    with self.subTest(scenario=scenario["id"]):
                        run_id, events = build_batch(
                            scenario
                        )

                        for event in events:
                            response = client.post(
                                "/ingest/events",
                                json=event,
                                headers={
                                    "Authorization":
                                        "Bearer " + token,
                                },
                            )

                            self.assertEqual(
                                response.status_code,
                                201,
                                response.text,
                            )

                            self.assertIs(
                                response.json()
                                ["payload"]["synthetic"],
                                True,
                            )

                        with SessionLocal.begin() as db:
                            run = save_external_run(
                                db,
                                agent_id,
                                run_id,
                                scenario["id"],
                            )

                            self.assertTrue(
                                run.passed,
                                run.details,
                            )

            with SessionLocal() as db:
                count = db.scalar(
                    select(func.count())
                    .select_from(Alert)
                    .where(Alert.server_id == server_id)
                )

                self.assertEqual(count, 0)

        finally:
            with SessionLocal.begin() as db:
                db.execute(
                    delete(LabRun).where(
                        LabRun.details.contains({
                            "agent_id": str(agent_id)
                        })
                    )
                )

                db.execute(
                    delete(Event).where(
                        Event.agent_id == agent_id
                    )
                )

                db.execute(
                    delete(Agent).where(
                        Agent.id == agent_id
                    )
                )

                db.execute(
                    delete(Server).where(
                        Server.id == server_id
                    )
                )


if __name__ == "__main__":
    unittest.main()
