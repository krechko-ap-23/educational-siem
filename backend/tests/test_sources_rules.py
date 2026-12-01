import os
import unittest
from datetime import datetime, timedelta, timezone
from time import monotonic
from unittest.mock import patch
from uuid import uuid4

from fastapi import Request
from sqlalchemy import text

from app.database import SessionLocal
from app.models import Agent, Alert, Event, Server
from app.rule_catalog import ALL_RULES
from app.ui import COOKIE, sessions, sources_page, rules_page


class SourcesRulesTest(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)

        self.now = datetime.now(timezone.utc)

        for table in (
            "servers",
            "agents",
            "events",
            "alerts",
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
            "path": "/ui",
            "scheme": "https",
            "headers": headers,
            "query_string": b"",
        })

    def make_server(self, name):
        server = Server(
            hostname=name,
            ip_address="192.0.2.10",
        )

        self.db.add(server)
        self.db.flush()

        return server

    def make_agent(
        self,
        server,
        name,
        active=True,
        seen=None,
    ):
        agent = Agent(
            server_id=server.id,
            name=name,
            version="1.0.0",
            is_active=active,
            last_seen_at=seen,
            token_hash=uuid4().hex * 2,
        )

        self.db.add(agent)
        self.db.flush()

        return agent

    def add_event(self, agent, timestamp):
        self.db.add(Event(
            agent_id=agent.id,
            occurred_at=timestamp,
            received_at=timestamp,
            severity="info",
            source="linux.journald",
            message="Source monitoring test",
            payload={},
        ))

        self.db.flush()

    def add_alert(self, server, rule, timestamp):
        self.db.add(Alert(
            server_id=server.id,
            rule_id=rule,
            status="new",
            synthetic=True,
            subject_key=str(uuid4()),
            window_start=timestamp,
            window_end=timestamp,
            created_at=timestamp,
            event_count=1,
            evidence_ids=[],
        ))

        self.db.flush()

    def test_source_connection_states(self):
        server = self.make_server("LINUX01")

        self.make_server("NO-AGENT-SERVER")

        recent = self.make_agent(
            server,
            "recent-agent",
            seen=self.now - timedelta(minutes=1),
        )

        self.make_agent(
            server,
            "stale-agent",
            seen=self.now - timedelta(minutes=10),
        )

        self.make_agent(
            server,
            "disabled-agent",
            active=False,
            seen=self.now,
        )

        self.make_agent(
            server,
            "never-agent",
        )

        self.make_agent(
            server,
            "future-agent",
            seen=self.now + timedelta(hours=1),
        )

        response = sources_page(
            self.request(), self.db
        )

        self.assertEqual(
            response.context["source_stats"],
            {
                "servers": 2,
                "agents": 5,
                "enabled": 4,
                "recent": 1,
                "stale": 1,
                "disabled": 1,
                "never": 1,
                "future": 1,
                "unregistered": 1,
            },
        )

        filtered = sources_page(
            self.request(),
            self.db,
            q="linux01",
            state="recent",
        ).context["sources"]

        self.assertEqual(len(filtered), 1)

        self.assertEqual(
            filtered[0]["agent_name"],
            "recent-agent",
        )

        self.assertNotIn(
            "token_hash", filtered[0]
        )

        self.assertNotIn(
            recent.token_hash,
            response.body.decode("utf-8"),
        )

    def test_source_event_statistics(self):
        server = self.make_server("LINUX01")

        agent = self.make_agent(
            server,
            "journald-agent",
        )

        latest = self.now - timedelta(minutes=5)

        for timestamp in (
            latest,
            self.now - timedelta(hours=10),
            self.now - timedelta(days=2),
            self.now + timedelta(hours=1),
        ):
            self.add_event(agent, timestamp)

        result = sources_page(
            self.request(), self.db
        ).context["sources"][0]

        self.assertEqual(
            result["events_24h"], 2
        )

        self.assertEqual(
            result["last_event_at"], latest
        )

    def test_rule_catalog_statistics_and_filters(self):
        server = self.make_server("LINUX01")

        ssh_rule = "ssh_real_failed_login_v1"
        windows_rule = "windows_audit_log_cleared_v1"

        for rule, timestamp in [
            (
                ssh_rule,
                self.now - timedelta(hours=1),
            ),
            (
                ssh_rule,
                self.now - timedelta(days=2),
            ),
            (
                windows_rule,
                self.now - timedelta(minutes=15),
            ),
            (
                "unknown_rule",
                self.now - timedelta(minutes=10),
            ),
        ]:
            self.add_alert(server, rule, timestamp)

        response = rules_page(
            self.request(), self.db
        )

        context = response.context

        self.assertEqual(
            context["summary"]["total"],
            len(ALL_RULES),
        )

        self.assertEqual(
            context["summary"]["triggered"], 2
        )

        self.assertEqual(
            context["summary"]["alerts_24h"], 2
        )

        self.assertEqual(
            context["rule_stats"][ssh_rule]["total"],
            2,
        )

        self.assertEqual(
            context["rule_stats"][ssh_rule]["alerts_24h"],
            1,
        )

        self.assertNotIn(
            "unknown_rule",
            context["rule_stats"],
        )

        filtered = rules_page(
            self.request(),
            self.db,
            q=windows_rule,
            priority="high",
            method="signature",
            source="windows.security",
        ).context["rules"]

        self.assertEqual(
            [rule.id for rule in filtered],
            [windows_rule],
        )

        empty = rules_page(
            self.request(),
            self.db,
            q="nonexistent-rule-abcdef",
        ).context

        self.assertEqual(empty["rules"], [])

    def test_authentication_required(self):
        request = self.request(authenticated=False)

        responses = [
            sources_page(request, self.db),
            rules_page(request, self.db),
        ]

        for response in responses:
            self.assertEqual(response.status_code, 303)
            self.assertEqual(
                response.headers["location"],
                "/ui/login",
            )


if __name__ == "__main__":
    unittest.main()
