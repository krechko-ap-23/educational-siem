import os
import unittest
from time import monotonic
from unittest.mock import patch
from uuid import uuid4

from fastapi import HTTPException, Request
from sqlalchemy import text

from app.audit import append_audit
from app.database import SessionLocal
from app.ui import audit_page, COOKIE, sessions


class AuditWebTests(unittest.TestCase):
    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)

        self.db.execute(text(
            "CREATE TEMP TABLE audit_logs "
            "(LIKE public.audit_logs INCLUDING DEFAULTS) "
            "ON COMMIT DROP"
        ))

        self.token = uuid4().hex
        sessions[self.token] = monotonic() + 60
        self.addCleanup(sessions.pop, self.token, None)

        env = patch.dict(os.environ, {
            "SIEM_UI_ORIGIN": "https://siem.lab.test:9443",
            "SIEM_UI_PASSWORD_HASH": (
                "00" * 16 + ":" + "00" * 32
            ),
        })

        env.start()
        self.addCleanup(env.stop)

    def request(self, authenticated=True):
        headers = []

        if authenticated:
            headers.append((
                b"cookie",
                f"{COOKIE}={self.token}".encode(),
            ))

        return Request({
            "type": "http",
            "method": "GET",
            "scheme": "https",
            "path": "/ui/audit",
            "headers": headers,
            "query_string": b"",
        })

    def add_entry(self, **kwargs):
        entry = append_audit(self.db, **kwargs)
        self.db.flush()
        return entry

    def render(self, **filters):
        return audit_page(
            self.request(), self.db, **filters
        )

    def test_authentication(self):
        response = audit_page(
            self.request(False), self.db
        )
        self.assertEqual(response.status_code, 303)
        self.assertEqual(
            response.headers["location"], "/ui/login"
        )

    def test_empty_page(self):
        response = self.render()
        self.assertEqual(response.context["matched"], 0)
        self.assertEqual(response.headers["cache-control"], "no-store")

    def test_outcome_and_action_filters(self):
        self.add_entry(action="auth.login")
        self.add_entry(
            action="auth.login",
            actor="anonymous",
            outcome="denied",
        )
        self.add_entry(action="auth.logout")

        response = self.render(
            action="auth.login", outcome="denied"
        )

        self.assertEqual(response.context["matched"], 1)
        self.assertEqual(response.context["stats"]["total"], 3)
        self.assertEqual(
            response.context["items"][0].actor, "anonymous"
        )

    def test_search(self):
        self.add_entry(action="auth.login")
        self.add_entry(action="auth.logout")

        response = self.render(q="Вход в систему")
        self.assertEqual(response.context["matched"], 1)

        response = self.render(q="%")
        self.assertEqual(response.context["matched"], 0)

    def test_pagination(self):
        for _ in range(26):
            self.add_entry(action="auth.logout")

        response = self.render(
            action="auth.logout", page=2
        )

        self.assertEqual(response.context["matched"], 26)
        self.assertEqual(len(response.context["items"]), 1)
        self.assertIn(
            "action=auth.logout",
            response.context["prev_url"],
        )

    def test_invalid_filters(self):
        for filters in (
            {"action": "unknown"},
            {"outcome": "unknown"},
            {"period": "unknown"},
        ):
            with self.subTest(filters=filters):
                with self.assertRaises(HTTPException) as error:
                    self.render(**filters)

                self.assertEqual(
                    error.exception.status_code, 422
                )
