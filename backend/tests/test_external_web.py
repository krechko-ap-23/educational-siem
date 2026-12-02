import os
import unittest

from datetime import datetime
from time import monotonic
from unittest.mock import patch
from uuid import uuid4

from asgi_client import ASGIClient
from sqlalchemy import delete, func, select

from app.main import app
from app.database import SessionLocal
from app.models import Agent, AuditLog, Event, LabRun, Server

from app.external_lab import (
    AGENT_NAME,
    GENERATOR,
    export_catalog,
)

from app.event_generator import build_batch
from app.ui import COOKIE, sessions, external_lab_csrf


ORIGIN = "https://siem.lab.test:9443"


class ExternalWebTests(unittest.TestCase):

    def test_external_workflow(self):
        token = uuid4().hex
        sessions[token] = monotonic() + 300

        self.addCleanup(
            sessions.pop, token, None
        )

        env = patch.dict(os.environ, {
            "SIEM_UI_ORIGIN": ORIGIN,
            "SIEM_UI_PASSWORD_HASH": (
                "00" * 16 + ":" + "00" * 32
            ),
        })

        env.start()
        self.addCleanup(env.stop)

        scenario = next(
            item
            for item in export_catalog()["scenarios"]
            if item["id"] == "docker_container_created_positive"
        )

        run_id, events = build_batch(scenario)

        with SessionLocal.begin() as db:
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

            agent_id = agent.id
            server_id = server.id

            for event in events:
                db.add(Event(
                    agent_id=agent_id,
                    occurred_at=datetime.fromisoformat(
                        event["occurred_at"]
                    ),
                    source=event["source"],
                    severity=event["severity"],
                    message=event["message"],
                    payload=event["payload"],
                ))

        try:
            with ASGIClient(
                app,
                base_url=ORIGIN,
                follow_redirects=False,
            ) as client:

                response = client.get("/ui/lab/external")
                self.assertEqual(response.status_code, 303)

                client.cookies[COOKIE] = token

                response = client.get("/ui/lab/external")
                self.assertEqual(response.status_code, 200)
                self.assertIn(str(run_id), response.text)

                form = {
                    "agent_id": str(agent_id),
                    "run_id": str(run_id),
                    "scenario_id": scenario["id"],
                    "csrf_token": external_lab_csrf(token),
                }

                response = client.post(
                    "/ui/lab/external/check",
                    data=form,
                    headers={"Origin": "https://invalid.test"},
                )

                self.assertEqual(response.status_code, 403)

                response = client.post(
                    "/ui/lab/external/check",
                    data=dict(form, csrf_token="invalid"),
                    headers={"Origin": ORIGIN},
                )

                self.assertEqual(response.status_code, 403)

                response = client.post(
                    "/ui/lab/external/check",
                    data=form,
                    headers={"Origin": ORIGIN},
                )

                self.assertEqual(response.status_code, 303)

                location = response.headers["location"]

                repeated = client.post(
                    "/ui/lab/external/check",
                    data=form,
                    headers={"Origin": ORIGIN},
                )

                self.assertEqual(repeated.status_code, 303)

                self.assertEqual(
                    repeated.headers["location"],
                    location,
                )

                response = client.get("/ui/lab/external")

                self.assertEqual(response.status_code, 200)
                self.assertIn("PASS", response.text)

            with SessionLocal() as db:
                count = db.scalar(
                    select(func.count())
                    .select_from(LabRun)
                    .where(
                        LabRun.details.contains({
                            "run_id": str(run_id),
                            "agent_id": str(agent_id),
                        })
                    )
                )

                self.assertEqual(count, 1)

        finally:
            with SessionLocal.begin() as db:
                runs = db.scalars(
                    select(LabRun).where(
                        LabRun.details.contains({
                            "agent_id": str(agent_id)
                        })
                    )
                ).all()

                ids = [str(run.id) for run in runs]

                if ids:
                    db.execute(
                        delete(AuditLog).where(
                            AuditLog.target_type == "lab_run",
                            AuditLog.target_id.in_(ids),
                        )
                    )

                for run in runs:
                    db.delete(run)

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
