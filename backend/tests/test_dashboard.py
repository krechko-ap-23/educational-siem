import unittest
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import text

from app.dashboard import build_dashboard
from app.database import SessionLocal
from app.models import Agent, Alert, Event, Server


class DashboardTest(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)

        self.now = datetime(
            2026, 1, 1, 12, 30,
            tzinfo=timezone.utc
        )
        self.since = self.now - timedelta(hours=24)

        # Временные таблицы изолированы от постоянных данных.
        for table in ("servers", "agents", "events", "alerts"):
            self.db.execute(text(
                f"CREATE TEMP TABLE {table} "
                f"(LIKE public.{table} INCLUDING DEFAULTS) "
                "ON COMMIT DROP"
            ))

    def make_server(self):
        server = Server(
            hostname=f"dashboard-test-{uuid4()}"
        )
        self.db.add(server)
        self.db.flush()
        return server

    def make_agent(self, server, active=True, seen=None):
        agent = Agent(
            server_id=server.id,
            name=f"agent-{uuid4()}",
            is_active=active,
            last_seen_at=seen,
        )
        self.db.add(agent)
        self.db.flush()
        return agent

    def add_event(
        self,
        agent,
        timestamp,
        severity="info",
        source="test.source",
    ):
        self.db.add(Event(
            agent_id=agent.id,
            occurred_at=timestamp,
            received_at=timestamp,
            severity=severity,
            source=source,
            message="Dashboard test",
            payload={},
        ))

    def add_alert(
        self,
        server,
        timestamp,
        rule="test_rule",
    ):
        self.db.add(Alert(
            rule_id=rule,
            server_id=server.id,
            subject_key=str(uuid4()),
            synthetic=True,
            window_start=timestamp,
            window_end=timestamp,
            event_count=1,
            evidence_ids=[],
            created_at=timestamp,
            status="new",
        ))

    def dashboard(self):
        self.db.flush()
        return build_dashboard(
            self.db,
            self.since,
            self.now,
        )

    def test_empty_database(self):
        result = self.dashboard()

        self.assertEqual(len(result["timeline"]), 24)

        for interval in result["timeline"]:
            self.assertEqual(interval["events"], 0)
            self.assertEqual(interval["alerts"], 0)

        self.assertTrue(all(
            item["count"] == 0
            for item in result["severities"]
        ))

        self.assertEqual(result["sources"], [])
        self.assertEqual(result["top_rules"], [])
        self.assertEqual(result["recent_alerts"], [])

        self.assertEqual(result["agents"], {
            "total": 0,
            "enabled": 0,
            "disabled": 0,
            "seen_24h": 0,
        })

    def test_hourly_intervals_and_time_boundaries(self):
        server = self.make_server()
        agent = self.make_agent(server)

        timestamps = [
            self.since - timedelta(seconds=1),
            self.since,
            self.since + timedelta(minutes=59),
            self.since + timedelta(hours=1),
            self.now - timedelta(seconds=1),
            self.now,
        ]

        for timestamp in timestamps:
            self.add_event(agent, timestamp)
            self.add_alert(server, timestamp)

        result = self.dashboard()
        timeline = result["timeline"]

        self.assertEqual(len(timeline), 24)

        for key in ("events", "alerts"):
            self.assertEqual(timeline[0][key], 2)
            self.assertEqual(timeline[1][key], 1)
            self.assertEqual(timeline[23][key], 1)
            self.assertEqual(
                sum(item[key] for item in timeline),
                4,
            )

    def test_event_severity_and_source_ranking(self):
        server = self.make_server()
        agent = self.make_agent(server)

        timestamp = self.since + timedelta(hours=2)

        for severity, source in [
            ("info", "linux.journald"),
            ("info", "linux.journald"),
            ("critical", "linux.journald"),
            ("warning", "nginx.access"),
            ("error", "nginx.access"),
        ]:
            self.add_event(
                agent, timestamp, severity, source
            )

        self.add_event(
            agent,
            self.since - timedelta(seconds=1),
            "critical",
            "excluded.source",
        )

        result = self.dashboard()

        counts = {
            item["name"]: item["count"]
            for item in result["severities"]
        }

        self.assertEqual(counts, {
            "debug": 0,
            "info": 2,
            "warning": 1,
            "error": 1,
            "critical": 1,
        })

        sources = [
            (item["name"], item["count"])
            for item in result["sources"]
        ]

        self.assertEqual(sources, [
            ("linux.journald", 3),
            ("nginx.access", 2),
        ])

    def test_agent_activity(self):
        server = self.make_server()

        self.make_agent(server, True, self.since)
        self.make_agent(
            server,
            True,
            self.since - timedelta(seconds=1),
        )
        self.make_agent(server, True, None)
        self.make_agent(server, False, self.since)
        self.make_agent(server, True, self.now)

        result = self.dashboard()

        self.assertEqual(result["agents"], {
            "total": 5,
            "enabled": 4,
            "disabled": 1,
            "seen_24h": 1,
        })

    def test_rule_ranking_and_recent_alerts(self):
        server = self.make_server()

        for offset, rule in [
            (1, "rule_a"),
            (2, "rule_b"),
            (3, "rule_a"),
            (4, "rule_c"),
            (5, "rule_a"),
            (6, "rule_b"),
        ]:
            self.add_alert(
                server,
                self.since + timedelta(hours=offset),
                rule,
            )

        result = self.dashboard()

        ranking = [
            (item["rule_id"], item["count"])
            for item in result["top_rules"]
        ]

        self.assertEqual(ranking, [
            ("rule_a", 3),
            ("rule_b", 2),
            ("rule_c", 1),
        ])

        recent = result["recent_alerts"]

        self.assertEqual(len(recent), 5)
        self.assertEqual(recent[0]["rule_id"], "rule_b")
        self.assertEqual(
            recent[0]["hostname"],
            server.hostname,
        )

        timestamps = [
            item["created_at"]
            for item in recent
        ]

        self.assertEqual(
            timestamps,
            sorted(timestamps, reverse=True),
        )


if __name__ == "__main__":
    unittest.main()
