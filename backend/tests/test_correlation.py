import unittest
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.correlate import FIND_WINDOWS
from app.database import SessionLocal
from app.models import Agent, Event, Server
from contextlib import nullcontext, redirect_stdout
from io import StringIO
from unittest.mock import patch

from sqlalchemy import select, text

from app.correlate import run_training_rule
from app.models import Alert

class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)
        self.addCleanup(self.db.rollback)

        self.servers = [
            Server(hostname="test-" + uuid4().hex)
            for _ in range(2)
        ]
        self.db.add_all(self.servers)
        self.db.flush()

        self.agents = [
            Agent(server_id=server.id, name="test-agent")
            for server in self.servers
        ]
        self.db.add_all(self.agents)
        self.db.flush()

    def add_events(
        self, offsets, ip="192.0.2.101",
        server=0, synthetic=True,
    ):
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        for offset in offsets:
            self.db.add(Event(
                agent_id=self.agents[server].id,
                occurred_at=base + offset,
                severity="warning",
                source="linux.journald",
                message="Temporary automated test",
                payload={
                    "event_type": "authentication_failure",
                    "service": "ssh",
                    "outcome": "failure",
                    "src_ip": ip,
                    "synthetic": synthetic,
                    "journal_cursor": "test-" + uuid4().hex,
                },
            ))

    def windows(self):
        self.db.flush()
        server_ids = {server.id for server in self.servers}
        return [
            row
            for row in self.db.execute(FIND_WINDOWS).mappings()
            if row["server_id"] in server_ids
        ]

    def test_four_events_do_not_trigger(self):
        self.add_events([
            timedelta(seconds=n) for n in (0, 10, 20, 30)
        ])
        self.assertEqual(self.windows(), [])

    def test_exactly_120_seconds_triggers(self):
        self.add_events([
            timedelta(seconds=n) for n in (0, 30, 60, 90, 120)
        ])
        windows = self.windows()
        self.assertEqual(len(windows), 1)
        self.assertEqual(windows[0]["event_count"], 5)
        self.assertEqual(len(windows[0]["evidence_ids"]), 5)

    def test_over_120_seconds_does_not_trigger(self):
        self.add_events([
            timedelta(seconds=n) for n in (0, 30, 60, 90)
        ] + [timedelta(seconds=120, microseconds=1)])
        self.assertEqual(self.windows(), [])

    def test_different_servers_do_not_combine(self):
        self.add_events([
            timedelta(seconds=n) for n in (0, 10, 20)
        ], server=0)
        self.add_events([
            timedelta(seconds=n) for n in (30, 40)
        ], server=1)
        self.assertEqual(self.windows(), [])

    def test_different_ips_do_not_combine(self):
        self.add_events([
            timedelta(seconds=n) for n in (0, 10, 20)
        ], ip="192.0.2.101")
        self.add_events([
            timedelta(seconds=n) for n in (30, 40)
        ], ip="192.0.2.102")
        self.assertEqual(self.windows(), [])

    def test_non_training_events_are_excluded(self):
        self.add_events([
            timedelta(seconds=n) for n in (0, 10, 20, 30, 40)
        ], synthetic=False)
        self.assertEqual(self.windows(), [])
    def test_late_event_updates_existing_alert(self):
        self.add_events([
            timedelta(seconds=n) for n in (0, 30, 60, 90, 120)
        ])
        self.db.flush()

        scoped_query = text(
            "SELECT * FROM ("
            + FIND_WINDOWS.text
            + ") AS candidate "
            "WHERE server_id = :test_server_id"
        ).bindparams(test_server_id=self.servers[0].id)

        def run_rule():
            output = StringIO()
            with (
                patch(
                    "app.correlate.FIND_WINDOWS",
                    scoped_query,
                ),
                patch("app.correlate.SessionLocal") as sessions,
                redirect_stdout(output),
            ):
                sessions.begin.return_value = nullcontext(self.db)
                run_training_rule()
            return output.getvalue()

        run_rule()

        window_end = datetime(
            2026, 1, 1, tzinfo=timezone.utc
        ) + timedelta(seconds=120)

        def original_alert():
            return self.db.scalar(
                select(Alert).where(
                    Alert.server_id == self.servers[0].id,
                    Alert.rule_id == "ssh_failed_login_v1",
                    Alert.window_end == window_end,
                    Alert.synthetic.is_(True),
                )
            )

        alert = original_alert()
        self.assertIsNotNone(alert)
        original_id = alert.id
        self.assertEqual(alert.event_count, 5)

        self.add_events([timedelta(seconds=1)])
        self.db.flush()

        late_event_id = self.db.scalar(
            select(Event.id).where(
                Event.agent_id == self.agents[0].id,
                Event.occurred_at == datetime(
                    2026, 1, 1, tzinfo=timezone.utc
                ) + timedelta(seconds=1),
            )
        )
        self.assertIsNotNone(late_event_id)

        run_rule()
        self.db.expire_all()

        updated = original_alert()
        self.assertEqual(updated.id, original_id)
        self.assertEqual(updated.event_count, 6)
        self.assertEqual(len(updated.evidence_ids), 6)
        self.assertIn(str(late_event_id), updated.evidence_ids)

        output = run_rule()
        self.assertIn(
            "Создано или обновлено оповещений: 0",
            output,
        )
    def test_server_filter_excludes_other_server(self):
        offsets = [
            timedelta(seconds=n) for n in (0, 30, 60, 90, 120)
        ]
        self.add_events(offsets, server=0)
        self.add_events(offsets, server=1)
        self.db.flush()

        with (
            patch("app.correlate.SessionLocal") as sessions,
            redirect_stdout(StringIO()),
        ):
            sessions.begin.return_value = nullcontext(self.db)
            run_training_rule(server_id=self.servers[0].id)

        self.db.expire_all()

        alerts = self.db.scalars(
            select(Alert).where(
                Alert.server_id.in_([
                    server.id for server in self.servers
                ])
            )
        ).all()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].server_id, self.servers[0].id)
        self.assertEqual(alerts[0].event_count, 5)
        self.assertEqual(len(alerts[0].evidence_ids), 5)

if __name__ == "__main__":
    unittest.main()
