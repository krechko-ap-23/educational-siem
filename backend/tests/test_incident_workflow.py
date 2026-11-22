import asyncio
import os
import unittest
from datetime import datetime, timezone
from time import monotonic
from unittest.mock import patch
from urllib.parse import urlencode
from uuid import uuid4

from fastapi import HTTPException, Request
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.database import SessionLocal
from app.models import Alert, AlertStatusHistory, Server
from app.ui import COOKIE, incident_status, sessions, status_csrf_token


class IncidentWorkflowTest(unittest.TestCase):
    origin = "https://localhost:9443"

    def setUp(self):
        self.token = uuid4().hex
        sessions[self.token] = monotonic() + 60
        self.addCleanup(sessions.pop, self.token, None)
        settings = patch.dict(os.environ, {
            "SIEM_UI_ORIGIN": self.origin,
            "SIEM_UI_PASSWORD_HASH": "00" * 16 + ":" + "00" * 32,
        })
        settings.start()
        self.addCleanup(settings.stop)

        with SessionLocal.begin() as db:
            server = Server(hostname=f"workflow-test-{uuid4()}")
            db.add(server)
            db.flush()
            now = datetime.now(timezone.utc)
            alert = Alert(
                rule_id="workflow_test", server_id=server.id,
                subject_key="test", synthetic=True, window_start=now,
                window_end=now, event_count=1, evidence_ids=[],
            )
            db.add(alert)
            db.flush()
            self.alert_id = alert.id

    def submit(self, previous="new", target="in_progress", **options):
        body = urlencode({
            "previous_status": previous,
            "new_status": target,
            "csrf_token": options.get("csrf", status_csrf_token(self.token)),
        }).encode()
        headers = [
            (b"origin", options.get("origin", self.origin).encode()),
            (b"content-type", b"application/x-www-form-urlencoded"),
        ]
        if options.get("authenticated", True):
            headers.append((b"cookie", f"{COOKIE}={self.token}".encode()))

        async def receive():
            return {"type": "http.request", "body": body}

        request = Request({"type": "http", "headers": headers}, receive)
        with SessionLocal() as db:
            return asyncio.run(incident_status(self.alert_id, request, db))

    def assert_rejected(self, expected, *args, **kwargs):
        with self.assertRaises(HTTPException) as error:
            self.submit(*args, **kwargs)
        self.assertEqual(error.exception.status_code, expected)

    def fetch_state(self):
        with SessionLocal() as db:
            status = db.get(Alert, self.alert_id).status
            history = db.scalars(
                select(AlertStatusHistory)
                .where(AlertStatusHistory.alert_id == self.alert_id)
                .order_by(AlertStatusHistory.id)
            ).all()
            return status, [
                (entry.previous_status, entry.new_status, entry.actor)
                for entry in history
            ]

    def test_auth_csrf_origin_and_invalid_transition(self):
        self.assert_rejected(401, authenticated=False)
        self.assert_rejected(403, csrf="")
        self.assert_rejected(403, csrf="other-session")
        self.assert_rejected(403, origin="https://invalid.example")
        self.assert_rejected(422, "new", "closed")
        self.assertEqual(self.fetch_state(), ("new", []))

    def test_transitions_and_stale_submission(self):
        result = self.submit()
        self.assertEqual(result.status_code, 303)
        self.assertEqual(result.headers["location"], f"/ui/alerts/{self.alert_id}")
        self.assert_rejected(409)
        self.assertEqual(self.submit("in_progress", "closed").status_code, 303)
        self.assert_rejected(422, "closed", "in_progress")
        self.assertEqual(self.fetch_state(), ("closed", [
            ("new", "in_progress", "operator"),
            ("in_progress", "closed", "operator"),
        ]))

    def test_history_cannot_be_modified_or_removed(self):
        self.submit()
        for statement in (
            "UPDATE alert_status_history SET actor = 'other' WHERE alert_id = :id",
            "DELETE FROM alert_status_history WHERE alert_id = :id",
        ):
            with self.subTest(statement=statement), SessionLocal() as db:
                with self.assertRaisesRegex(DBAPIError, "history is append-only"):
                    db.execute(text(statement), {"id": self.alert_id})
        self.assertEqual(self.fetch_state(), ("in_progress", [
            ("new", "in_progress", "operator"),
        ]))
