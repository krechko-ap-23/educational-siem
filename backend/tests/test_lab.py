import os
import unittest
from datetime import datetime, timezone
from time import monotonic
from unittest.mock import patch
from uuid import uuid4

from fastapi import HTTPException, Request
from sqlalchemy import text

from app.database import SessionLocal
from app.models import Alert
from app.ui import (
    ALERTS_PAGE_SIZE,
    ALL_RULES,
    COOKIE,
    lab_page,
    sessions,
)


class LabTest(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)

        self.db.execute(text(
            "CREATE TEMP TABLE alerts "
            "(LIKE public.alerts INCLUDING DEFAULTS) "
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
            "path": "/ui/lab",
            "headers": headers,
            "query_string": b"",
        })

    def add_alert(
        self,
        rule_id="lab_test_rule",
        synthetic=True,
        status="new",
        subject=None,
    ):
        now = datetime.now(timezone.utc)

        alert = Alert(
            id=uuid4(),
            server_id=uuid4(),
            rule_id=rule_id,
            subject_key=subject or uuid4().hex,
            synthetic=synthetic,
            status=status,
            window_start=now,
            window_end=now,
            created_at=now,
            event_count=5,
            evidence_ids=[],
        )

        self.db.add(alert)
        self.db.flush()
        return alert

    def render(self, **filters):
        return lab_page(
            self.request(),
            self.db,
            **filters,
        )

    def test_only_synthetic_alerts_are_visible(self):
        self.add_alert("lab_synthetic_new")
        self.add_alert(
            "lab_synthetic_closed",
            status="closed",
        )
        self.add_alert(
            "lab_real_hidden",
            synthetic=False,
        )

        response = self.render()
        context = response.context

        self.assertEqual(context["stats"], {
            "total": 2,
            "new": 1,
            "in_progress": 0,
            "closed": 1,
        })

        self.assertEqual(context["matched"], 2)

        self.assertNotIn(
            "lab_real_hidden",
            response.body.decode(),
        )

    def test_filters_and_global_statistics(self):
        self.add_alert(
            "rule_a",
            status="closed",
        )
        self.add_alert("rule_a")
        self.add_alert(
            "rule_b",
            status="closed",
        )

        context = self.render(
            rule="rule_a",
            status="closed",
        ).context

        self.assertEqual(context["matched"], 1)
        self.assertEqual(context["stats"]["total"], 3)
        self.assertEqual(context["stats"]["closed"], 2)

        alert = context["alerts"][0]

        self.assertEqual(alert.rule_id, "rule_a")
        self.assertEqual(alert.status, "closed")

    def test_search_and_investigation_link(self):
        rule = next(
            item for item in ALL_RULES
            if item.id == "ssh_failed_login_v1"
        )

        alert = self.add_alert(rule.id)

        response = self.render(q=rule.title)

        self.assertEqual(response.context["matched"], 1)

        self.assertIn(
            f'/ui/alerts/{alert.id}?from_lab=1',
            response.body.decode(),
        )

        scenarios = {
            item["id"]: item
            for item in response.context["scenarios"]
        }

        self.assertEqual(
            scenarios[rule.id]["count"],
            1,
        )

    def test_pagination_preserves_filter(self):
        for _ in range(ALERTS_PAGE_SIZE + 1):
            self.add_alert(
                "page_rule",
                status="new",
            )

        first = self.render(
            rule="page_rule",
            status="new",
        ).context

        second = self.render(
            rule="page_rule",
            status="new",
            page=2,
        ).context

        self.assertEqual(
            len(first["alerts"]),
            ALERTS_PAGE_SIZE,
        )

        self.assertEqual(len(second["alerts"]), 1)
        self.assertEqual(second["page_count"], 2)

        self.assertIn("rule=page_rule", first["next_url"])
        self.assertIn("status=new", first["next_url"])
        self.assertIn("page=2", first["next_url"])

        self.assertIsNone(second["next_url"])

    def test_empty_lab_and_authentication(self):
        response = self.render()

        self.assertEqual(response.context["matched"], 0)

        self.assertIn(
            "Учебных оповещений не найдено",
            response.body.decode(),
        )

        anonymous = lab_page(
            self.request(authenticated=False),
            self.db,
        )

        self.assertEqual(anonymous.status_code, 303)
        self.assertEqual(
            anonymous.headers["location"],
            "/ui/login",
        )

        with self.assertRaises(HTTPException) as error:
            self.render(status="invalid")

        self.assertEqual(
            error.exception.status_code,
            422,
        )


if __name__ == "__main__":
    unittest.main()
