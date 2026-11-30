import unittest
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select, text

from app.database import SessionLocal
from app.models import Agent, Server, Event, Alert
from app.windows_sequence_correlate import (
    RULE_ID,
    detect,
    find_sequences,
)
from app.windows_normalizer import normalize_windows_event


class WindowsSequenceTests(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)
        self.addCleanup(self.db.rollback)

        database = self.db.scalar(
            text("SELECT current_database()")
        )

        if database != "siem_windows_test":
            raise RuntimeError(
                "Tests require siem_windows_test"
            )

        self.servers = [
            Server(hostname="sequence-test-" + uuid4().hex)
            for _ in range(2)
        ]

        self.db.add_all(self.servers)
        self.db.flush()

        self.agents = [
            Agent(
                server_id=server.id,
                name="sequence-test-agent",
            )
            for server in self.servers
        ]

        self.db.add_all(self.agents)
        self.db.flush()

        self.now = datetime.now(timezone.utc)
        self.sid = "S-1-5-21-100-200-300-1001"
        self.record_id = 0

    def add_event(
        self,
        event_id,
        offset=0,
        sid=None,
        group_sid="S-1-5-32-544",
        server=0,
        synthetic=False,
        record_id=None,
        received_offset=0,
    ):
        self.record_id += 1
        sid = sid or self.sid

        if event_id == 4720:
            data = {
                "TargetUserSid": sid,
                "TargetUserName": "test-user",
            }
        else:
            data = {
                "TargetSid": group_sid,
                "MemberSid": sid,
            }

        payload = normalize_windows_event(
            "windows.security",
            {
                "event_id": event_id,
                "log_name": "Security",
                "provider": (
                    "Microsoft-Windows-Security-Auditing"
                ),
                "record_id": (
                    record_id
                    if record_id is not None
                    else self.record_id
                ),
                "synthetic": synthetic,
                "event_data": data,
            },
        )

        event = Event(
            agent_id=self.agents[server].id,
            source="windows.security",
            severity="warning",
            message="Controlled sequence test",
            occurred_at=self.now + timedelta(
                seconds=offset
            ),
            received_at=self.now + timedelta(
                seconds=received_offset
            ),
            payload=payload,
        )

        self.db.add(event)
        self.db.flush()

        return event

    def add_sequence(self):
        first = self.add_event(4720)
        second = self.add_event(4732, offset=30)
        return first, second

    def sequences(self, since=None):
        return find_sequences(
            self.db,
            since=since,
            server_id=self.servers[0].id,
        )

    def run_detection(self, apply=True, since=None):
        return detect(
            self.db,
            since=since,
            apply=apply,
            server_id=self.servers[0].id,
        )

    def alerts(self):
        return self.db.scalars(
            select(Alert).where(
                Alert.rule_id == RULE_ID,
                Alert.server_id == self.servers[0].id,
            )
        ).all()

    def test_valid_sequence(self):
        self.add_sequence()
        self.assertEqual(len(self.sequences()), 1)

    def test_creation_without_group_addition(self):
        self.add_event(4720)
        self.assertEqual(self.sequences(), [])

    def test_group_addition_without_creation(self):
        self.add_event(4732)
        self.assertEqual(self.sequences(), [])

    def test_different_users(self):
        self.add_event(4720)
        self.add_event(
            4732,
            offset=30,
            sid="S-1-5-21-100-200-300-1002",
        )
        self.assertEqual(self.sequences(), [])

    def test_different_servers(self):
        self.add_event(4720)
        self.add_event(
            4732, offset=30, server=1
        )
        self.assertEqual(self.sequences(), [])

    def test_outside_time_window(self):
        self.add_event(4720)
        self.add_event(4732, offset=301)
        self.assertEqual(self.sequences(), [])

    def test_exact_time_boundary(self):
        self.add_event(4720)
        self.add_event(4732, offset=300)
        self.assertEqual(len(self.sequences()), 1)

    def test_reverse_sequence(self):
        self.add_event(4732)
        self.add_event(4720, offset=30)
        self.assertEqual(self.sequences(), [])

    def test_non_admin_group(self):
        self.add_event(4720)
        self.add_event(
            4732,
            offset=30,
            group_sid="S-1-5-32-545",
        )
        self.assertEqual(self.sequences(), [])

    def test_synthetic_event_excluded(self):
        self.add_event(4720, synthetic=True)
        self.add_event(4732, offset=30)
        self.assertEqual(self.sequences(), [])

    def test_duplicate_records(self):
        self.add_event(4720, record_id=100)

        for _ in range(2):
            self.add_event(
                4732,
                offset=30,
                record_id=101,
            )

        self.assertEqual(len(self.sequences()), 1)

        _, created = self.run_detection()
        self.assertEqual(created, 1)

    def test_alert_evidence(self):
        first, second = self.add_sequence()

        self.run_detection()
        alerts = self.alerts()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_count, 2)
        self.assertFalse(alerts[0].synthetic)

        self.assertEqual(
            alerts[0].evidence_ids,
            [str(first.id), str(second.id)],
        )

    def test_repeated_detection(self):
        self.add_sequence()
        self.run_detection()

        original_id = self.alerts()[0].id

        _, created = self.run_detection()

        self.assertEqual(created, 0)
        self.assertEqual(len(self.alerts()), 1)
        self.assertEqual(
            self.alerts()[0].id,
            original_id,
        )

    def test_dry_run(self):
        self.add_sequence()

        rows, created = self.run_detection(
            apply=False
        )

        self.assertEqual(len(rows), 1)
        self.assertEqual(created, 0)
        self.assertEqual(self.alerts(), [])

    def test_late_arriving_creation(self):
        self.add_event(
            4732,
            offset=30,
            received_offset=40,
        )

        self.assertEqual(self.sequences(), [])

        self.add_event(
            4720,
            offset=0,
            received_offset=60,
        )

        rows, created = self.run_detection(
            since=self.now + timedelta(seconds=50)
        )

        self.assertEqual(len(rows), 1)
        self.assertEqual(created, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
