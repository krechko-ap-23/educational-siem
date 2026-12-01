import os
import unittest
from datetime import datetime, timedelta, timezone
from time import monotonic
from unittest.mock import patch
from urllib.parse import parse_qs
from uuid import uuid4

from fastapi import HTTPException, Request
from sqlalchemy import text

from app.database import SessionLocal
from app.models import Agent, Event, Server
from app.ui import COOKIE, events_page, event_page, sessions


class EventExplorerTest(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)

        self.now = datetime.now(timezone.utc)

        for table in ("servers", "agents", "events"):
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
            "path": "/ui/events",
            "scheme": "https",
            "headers": headers,
            "query_string": b"",
        })

    def make_agent(self, hostname):
        server = Server(
            hostname=hostname,
            ip_address="192.0.2.10",
        )
        self.db.add(server)
        self.db.flush()

        agent = Agent(
            server_id=server.id,
            name=f"{hostname}-collector",
            version="0.1.0",
            is_active=True,
        )
        self.db.add(agent)
        self.db.flush()

        return agent

    def add_event(
        self,
        agent,
        message="Test event",
        severity="info",
        source="linux.journald",
        timestamp=None,
        payload=None,
    ):
        timestamp = timestamp or self.now

        event = Event(
            agent_id=agent.id,
            occurred_at=timestamp,
            received_at=timestamp,
            severity=severity,
            source=source,
            message=message,
            payload=payload or {},
        )

        self.db.add(event)
        self.db.flush()

        return event

    def listing(self, **filters):
        response = events_page(
            self.request(),
            self.db,
            **filters,
        )
        return response.context

    def test_combined_filters_and_literal_search(self):
        linux = self.make_agent("LINUX01")
        windows = self.make_agent("WINDOWS01")

        target = self.add_event(
            linux,
            message="Token 100%_done",
            severity="warning",
        )

        self.add_event(
            linux,
            message="Token 100AXdone",
            severity="warning",
        )

        self.add_event(
            windows,
            message="Token 100%_done",
            severity="warning",
        )

        self.add_event(
            linux,
            message="Token 100%_done",
            severity="info",
        )

        self.add_event(
            linux,
            message="Token 100%_done",
            severity="warning",
            source="nginx.access",
        )

        result = self.listing(
            source="JOURNALD",
            severity="warning",
            q="100%_done",
            server="linux01",
        )

        self.assertEqual(result["total"], 1)

        event, hostname, agent_name = result["events"][0]

        self.assertEqual(event.id, target.id)
        self.assertEqual(hostname, "LINUX01")
        self.assertEqual(
            agent_name,
            "LINUX01-collector",
        )

    def test_time_period_and_empty_results(self):
        agent = self.make_agent("LINUX01")

        recent = self.add_event(
            agent,
            timestamp=self.now - timedelta(minutes=10),
        )

        self.add_event(
            agent,
            timestamp=self.now - timedelta(hours=2),
        )

        result = self.listing(period="1h")

        self.assertEqual(result["total"], 1)
        self.assertEqual(
            result["events"][0][0].id,
            recent.id,
        )

        empty = self.listing(q="nonexistent-value")

        self.assertEqual(empty["total"], 0)
        self.assertEqual(empty["events"], [])
        self.assertEqual(empty["start_row"], 0)
        self.assertEqual(empty["end_row"], 0)

    def test_pagination_and_ordering(self):
        agent = self.make_agent("LINUX01")

        ids = []

        for offset in range(55):
            event = self.add_event(
                agent,
                timestamp=(
                    self.now - timedelta(seconds=offset)
                ),
            )
            ids.append(event.id)

        first = self.listing(page=1)
        second = self.listing(page=2)

        self.assertEqual(first["total"], 55)
        self.assertEqual(first["total_pages"], 2)

        self.assertEqual(len(first["events"]), 50)
        self.assertEqual(len(second["events"]), 5)

        self.assertEqual(
            [row[0].id for row in first["events"]],
            ids[:50],
        )

        self.assertEqual(
            [row[0].id for row in second["events"]],
            ids[50:],
        )

        self.assertEqual(
            self.listing(page=9999)["page"],
            2,
        )

    def test_event_details_and_filter_preservation(self):
        agent = self.make_agent("LINUX01")

        event = self.add_event(
            agent,
            message="Failed login",
            severity="warning",
            payload={"original": "test-private-value"},
        )

        with patch(
            "app.ui.redact_event_payload",
            return_value={
                "example": "<script>alert(1)</script>",
                "masked": "[REDACTED]",
            },
        ) as redact:

            response = event_page(
                event.id,
                self.request(),
                self.db,
                source="journald",
                severity="warning",
                q="Failed login",
                server="LINUX01",
                period="24h",
                page=2,
            )

        redact.assert_called_once_with(event.payload)

        context = response.context

        self.assertEqual(
            context["event_origin"]["hostname"],
            "LINUX01",
        )

        params = parse_qs(
            context["filter_query"].lstrip("?")
        )

        self.assertEqual(params, {
            "source": ["journald"],
            "severity": ["warning"],
            "q": ["Failed login"],
            "server": ["LINUX01"],
            "period": ["24h"],
            "page": ["2"],
        })

        html = response.body.decode("utf-8")

        self.assertNotIn(
            "test-private-value", html
        )

        self.assertNotIn(
            "<script>alert(1)</script>", html
        )

        self.assertIn(
            "&lt;script&gt;", html
        )

        self.assertIn("[REDACTED]", html)

        self.assertEqual(
            response.headers["cache-control"],
            "no-store",
        )

        self.assertIn(
            "default-src 'none'",
            response.headers["content-security-policy"],
        )

    def test_authentication_required(self):
        request = self.request(authenticated=False)

        responses = [
            events_page(request, self.db),
            event_page(uuid4(), request, self.db),
        ]

        for response in responses:
            self.assertEqual(response.status_code, 303)
            self.assertEqual(
                response.headers["location"],
                "/ui/login",
            )

    def test_missing_event(self):
        with self.assertRaises(HTTPException) as error:
            event_page(
                uuid4(),
                self.request(),
                self.db,
            )

        self.assertEqual(
            error.exception.status_code,
            404,
        )


if __name__ == "__main__":
    unittest.main()
