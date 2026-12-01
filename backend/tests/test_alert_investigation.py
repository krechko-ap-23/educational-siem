import asyncio
import os
import unittest
from datetime import datetime, timedelta, timezone
from time import monotonic
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import uuid4

from fastapi import Request
from sqlalchemy import text

from app.database import SessionLocal
from app.models import Agent, Alert, Event, Server
from app.ui import (
    COOKIE,
    alerts_page,
    incident_page,
    incident_status,
    sessions,
    status_csrf_token,
    ai_csrf_token,
)


class AlertInvestigationTest(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)

        self.now = datetime.now(timezone.utc)

        for table in (
            "servers",
            "agents",
            "events",
            "alerts",
            "alert_status_history",
        ):
            self.db.execute(text(
                f"CREATE TEMP TABLE {table} "
                f"(LIKE public.{table} INCLUDING DEFAULTS) "
                "ON COMMIT DROP"
            ))

        self.token = uuid4().hex

        sessions[self.token] = monotonic() + 60
        self.addCleanup(
            sessions.pop, self.token, None
        )

        settings = patch.dict(os.environ, {
            "SIEM_UI_ORIGIN":
                "https://siem.lab.test:9443",
            "SIEM_UI_PASSWORD_HASH":
                "00" * 16 + ":" + "00" * 32,
        })

        settings.start()
        self.addCleanup(settings.stop)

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
            "path": "/ui/alerts",
            "scheme": "https",
            "headers": headers,
            "query_string": b"",
        })

    def make_server(self, hostname="LINUX01"):
        server = Server(hostname=hostname)

        self.db.add(server)
        self.db.flush()

        return server

    def make_event(self, server, timestamp, payload=None):
        agent = Agent(
            server_id=server.id,
            name=str(uuid4()),
            is_active=True,
        )

        self.db.add(agent)
        self.db.flush()

        event = Event(
            agent_id=agent.id,
            occurred_at=timestamp,
            received_at=timestamp,
            severity="warning",
            source="linux.journald",
            message="Test evidence",
            payload=payload or {},
        )

        self.db.add(event)
        self.db.flush()

        return event

    def make_alert(
        self,
        server=None,
        rule="ssh_real_failed_login_v1",
        status="new",
        evidence=None,
        synthetic=False,
        timestamp=None,
    ):
        timestamp = timestamp or self.now
        evidence = evidence or []

        alert = Alert(
            server_id=server.id if server else uuid4(),
            rule_id=rule,
            status=status,
            synthetic=synthetic,
            subject_key=str(uuid4()),
            window_start=timestamp,
            window_end=timestamp,
            created_at=timestamp,
            event_count=max(1, len(evidence)),
            evidence_ids=evidence,
        )

        self.db.add(alert)
        self.db.flush()

        return alert

    def test_alert_statistics_and_metadata(self):
        linux = self.make_server("LINUX01")
        windows = self.make_server("WINDOWS01")

        self.make_alert(linux)

        self.make_alert(
            linux,
            status="closed",
        )

        self.make_alert(
            windows,
            rule="windows_audit_log_cleared_v1",
            status="in_progress",
        )

        response = alerts_page(
            self.request(), self.db
        )

        context = response.context

        self.assertEqual(context["total_all"], 3)

        self.assertEqual(
            context["status_counts"],
            {
                "new": 1,
                "in_progress": 1,
                "closed": 1,
            },
        )

        self.assertEqual(
            context["server_names"][linux.id],
            "LINUX01",
        )

        self.assertEqual(
            context["rules"][
                "windows_audit_log_cleared_v1"
            ].severity,
            "high",
        )

        by_server = alerts_page(
            self.request(),
            self.db,
            q="linux01",
        ).context

        self.assertEqual(by_server["total"], 2)

        by_priority = alerts_page(
            self.request(),
            self.db,
            q="high",
        ).context

        self.assertEqual(by_priority["total"], 1)

        by_title = alerts_page(
            self.request(),
            self.db,
            q="Очистка журнала",
        ).context

        self.assertEqual(by_title["total"], 1)

    def test_alert_pagination(self):
        server = self.make_server()

        for offset in range(21):
            self.make_alert(
                server,
                timestamp=(
                    self.now - timedelta(seconds=offset)
                ),
            )

        first = alerts_page(
            self.request(), self.db, page=1
        ).context

        second = alerts_page(
            self.request(), self.db, page=2
        ).context

        self.assertEqual(first["total"], 21)
        self.assertEqual(first["total_pages"], 2)
        self.assertEqual(len(first["alerts"]), 20)
        self.assertEqual(len(second["alerts"]), 1)

        self.assertTrue(first["has_next_page"])
        self.assertFalse(second["has_next_page"])

        redirect = alerts_page(
            self.request(), self.db, page=999
        )

        self.assertEqual(redirect.status_code, 303)
        self.assertEqual(
            redirect.headers["location"],
            "/ui/alerts?page=2",
        )

    def test_incident_rendering_and_evidence_order(self):
        server = self.make_server()

        early = self.make_event(
            server,
            self.now - timedelta(minutes=2),
            {
                "username": "test-user",
                "src_ip": "192.0.2.15",
                "password": "test-secret-value",
            },
        )

        late = self.make_event(
            server,
            self.now - timedelta(minutes=1),
        )

        missing = str(uuid4())

        alert = self.make_alert(
            server,
            evidence=[
                str(late.id),
                missing,
                str(early.id),
            ],
        )

        response = incident_page(
            alert.id,
            self.request(),
            self.db,
            status="new",
            page=2,
            q="ssh",
        )

        self.assertEqual(response.status_code, 200)

        context = response.context

        self.assertEqual(context["evidence_total"], 3)
        self.assertEqual(context["available_evidence"], 2)

        self.assertEqual(
            [item["id"] for item in context["evidence"]],
            [
                str(early.id),
                str(late.id),
                missing,
            ],
        )

        self.assertEqual(
            context["alert_server"].hostname,
            "LINUX01",
        )

        self.assertEqual(
            context["detection_rule"].severity,
            "medium",
        )

        first_evidence = context["evidence"][0]

        self.assertEqual(
            first_evidence["computer"],
            "LINUX01",
        )

        self.assertEqual(
            first_evidence["ip_address"],
            "192.0.2.15",
        )

        self.assertEqual(
            context["next_status"],
            "in_progress",
        )

        self.assertEqual(
            context["csrf_token"],
            status_csrf_token(self.token),
        )

        self.assertEqual(
            context["ai_csrf_token"],
            ai_csrf_token(self.token),
        )

        self.assertEqual(
            parse_qs(
                context["filter_query"].lstrip("?")
            ),
            {
                "status": ["new"],
                "page": ["2"],
                "q": ["ssh"],
            },
        )

        html = response.body.decode("utf-8")

        self.assertNotIn("test-secret-value", html)
        self.assertIn("[СКРЫТО]", html)
        self.assertIn(
            "Доказательства обнаружения",
            html,
        )

        self.assertEqual(
            response.headers["cache-control"],
            "no-store",
        )

    def test_unknown_rule_and_lab_navigation(self):
        alert = self.make_alert(
            rule="unknown_test_rule",
            status="closed",
            synthetic=True,
            evidence=[str(uuid4())],
        )

        response = incident_page(
            alert.id,
            self.request(),
            self.db,
            from_lab=True,
        )

        self.assertEqual(response.status_code, 200)

        context = response.context

        self.assertIsNone(context["detection_rule"])
        self.assertIsNone(context["alert_server"])
        self.assertIsNone(context["next_status"])

        self.assertEqual(context["available_evidence"], 0)
        self.assertEqual(context["evidence_total"], 1)

        self.assertTrue(context["return_to_lab"])
        self.assertEqual(
            context["filter_query"],
            "?from_lab=1",
        )

        self.assertIn(
            "Расследование завершено",
            response.body.decode("utf-8"),
        )


    def test_combined_alert_filters(self):
        server = self.make_server()

        target = self.make_alert(
            server,
            rule="windows_audit_log_cleared_v1",
            timestamp=self.now - timedelta(minutes=10),
        )

        self.make_alert(
            server,
            rule="windows_audit_log_cleared_v1",
            synthetic=True,
            timestamp=self.now - timedelta(minutes=10),
        )

        self.make_alert(
            server,
            rule="ssh_real_failed_login_v1",
            timestamp=self.now - timedelta(minutes=10),
        )

        self.make_alert(
            server,
            rule="windows_audit_log_cleared_v1",
            timestamp=self.now - timedelta(days=2),
        )

        response = alerts_page(
            self.request(),
            self.db,
            priority="high",
            kind="collected",
            period="24h",
        )

        context = response.context

        self.assertEqual(context["total"], 1)
        self.assertEqual(
            context["alerts"][0].id,
            target.id,
        )

        incident = incident_page(
            target.id,
            self.request(),
            self.db,
            priority="high",
            kind="collected",
            period="24h",
        )

        self.assertEqual(
            parse_qs(incident.context["filter_query"].lstrip("?")),
            {
                "priority": ["high"],
                "kind": ["collected"],
                "period": ["24h"],
            },
        )

    def test_status_redirect_preserves_advanced_filters(self):
        body = urlencode({
            "previous_status": "new",
            "new_status": "in_progress",
            "csrf_token": status_csrf_token(self.token),
        }).encode()

        async def receive():
            return {
                "type": "http.request",
                "body": body,
            }

        request = Request({
            "type": "http",
            "method": "POST",
            "headers": [
                (
                    b"origin",
                    b"https://siem.lab.test:9443",
                ),
                (
                    b"content-type",
                    b"application/x-www-form-urlencoded",
                ),
                (
                    b"cookie",
                    f"{COOKIE}={self.token}".encode(),
                ),
            ],
        }, receive)

        alert_id = uuid4()

        with patch("app.ui.change_alert_status") as change:
            response = asyncio.run(
                incident_status(
                    alert_id,
                    request,
                    self.db,
                    status="new",
                    q="test",
                    priority="high",
                    kind="collected",
                    period="24h",
                )
            )

        change.assert_called_once()

        self.assertEqual(response.status_code, 303)

        location = urlsplit(
            response.headers["location"]
        )

        self.assertEqual(
            location.path,
            f"/ui/alerts/{alert_id}",
        )

        self.assertEqual(
            parse_qs(location.query),
            {
                "status": ["new"],
                "q": ["test"],
                "priority": ["high"],
                "kind": ["collected"],
                "period": ["24h"],
            },
        )

    def test_authentication_required(self):
        request = self.request(authenticated=False)

        responses = [
            alerts_page(request, self.db),
            incident_page(
                uuid4(), request, self.db
            ),
        ]

        for response in responses:
            self.assertEqual(response.status_code, 303)
            self.assertEqual(
                response.headers["location"],
                "/ui/login",
            )


if __name__ == "__main__":
    unittest.main()
