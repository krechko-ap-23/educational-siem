import os
import unittest

from datetime import datetime, timezone
from time import monotonic
from unittest.mock import patch
from uuid import uuid4

from fastapi import Request
from sqlalchemy import text

from app.database import SessionLocal
from app.models import Alert
from app.ui import (
    COOKIE,
    alert_list_query,
    alerts_page,
    incident_page,
    sessions,
)


class RiskWebTests(unittest.TestCase):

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
        return Request({
            "type": "http",
            "method": "GET",
            "scheme": "https",
            "path": "/ui/alerts",
            "headers": [
                (b"cookie", f"{COOKIE}={self.token}".encode())
            ] if authenticated else [],
            "query_string": b"",
        })

    def add_alert(self, rule_id, count, synthetic=False):
        now = datetime.now(timezone.utc)

        alert = Alert(
            id=uuid4(),
            server_id=uuid4(),
            rule_id=rule_id,
            subject_key=uuid4().hex,
            synthetic=synthetic,
            status="new",
            created_at=now,
            window_start=now,
            window_end=now,
            event_count=count,
            evidence_ids=[],
        )
        self.db.add(alert)
        self.db.flush()
        return alert

    def render(self, **filters):
        return alerts_page(
            self.request(), self.db, **filters
        )

    def test_sort_before_pagination(self):
        high = self.add_alert(
            "ssh_failed_then_success_v1", 6
        )
        medium = self.add_alert(
            "windows_failed_login_v1", 5
        )
        low = self.add_alert(
            "linux_sudo_root_command_v1", 1
        )

        with patch("app.ui.ALERTS_PAGE_SIZE", 2):
            first = self.render(sort="risk")
            second = self.render(sort="risk", page=2)

        self.assertEqual(
            [a.id for a in first.context["alerts"]],
            [high.id, medium.id],
        )
        self.assertEqual(
            [a.id for a in second.context["alerts"]],
            [low.id],
        )

    def test_high_filter(self):
        high = self.add_alert(
            "ssh_failed_then_success_v1", 6
        )
        self.add_alert("windows_failed_login_v1", 5)

        response = self.render(risk="high")
        self.assertEqual(response.context["total"], 1)
        self.assertEqual(
            response.context["alerts"][0].id, high.id
        )

    def test_unknown_not_low(self):
        self.add_alert("unknown_rule", 10)
        low = self.add_alert(
            "linux_sudo_root_command_v1", 1
        )

        response = self.render(risk="low")
        self.assertEqual(response.context["total"], 1)
        self.assertEqual(
            response.context["alerts"][0].id, low.id
        )

    def test_unknown_filter(self):
        unknown = self.add_alert("unknown_rule", 10)
        response = self.render(risk="unknown")

        self.assertEqual(response.context["total"], 1)
        self.assertEqual(
            response.context["alerts"][0].id, unknown.id
        )

    def test_filter_combination(self):
        actual = self.add_alert(
            "ssh_failed_then_success_v1", 6
        )
        self.add_alert(
            "ssh_failed_then_success_v1", 6, True
        )

        response = self.render(
            risk="high", kind="collected"
        )

        self.assertEqual(response.context["total"], 1)
        self.assertEqual(
            response.context["alerts"][0].id, actual.id
        )

    def test_query_preserved(self):
        result = alert_list_query(
            "new", 2, "SSH", "", "collected",
            "24h", "high", "risk"
        )

        self.assertIn("risk=high", result)
        self.assertIn("sort=risk", result)
        self.assertIn("page=2", result)
        self.assertIn("status=new", result)

    def test_incident_assessment(self):
        alert = self.add_alert(
            "ssh_failed_then_success_v1", 6
        )

        response = incident_page(
            alert.id,
            self.request(),
            self.db,
            risk="high",
            sort="risk",
        )

        self.assertEqual(
            response.context["risk_assessment"].score, 75
        )
        self.assertIn(
            "risk=high", response.context["filter_query"]
        )
        self.assertIn(
            "sort=risk", response.context["filter_query"]
        )

    def test_auth_required(self):
        response = alerts_page(
            self.request(False), self.db, sort="risk"
        )
        self.assertEqual(response.status_code, 303)
