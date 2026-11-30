import unittest
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select, text

from app.database import SessionLocal
from app.models import Agent, Server, Event, Alert
from app.rule_catalog import WINDOWS_SIGNATURES
from app.windows_security_correlate import detect


class WindowsSignatureDatabaseTests(unittest.TestCase):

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

        self.server = Server(
            hostname="signature-test-" + uuid4().hex
        )

        self.db.add(self.server)
        self.db.flush()

        self.agent = Agent(
            server_id=self.server.id,
            name="signature-test-agent",
        )

        self.db.add(self.agent)
        self.db.flush()

        self.now = datetime.now(timezone.utc)
        self.record_id = 0

    def add_event(
        self,
        rule,
        synthetic=False,
        record_id=None,
        occurred_at=None,
        received_at=None,
    ):
        self.record_id += 1

        if rule.source == "windows.system":
            channel = "System"
            provider = "Service Control Manager"
        else:
            channel = "Security"
            provider = (
                "Microsoft-Windows-Eventlog"
                if rule.event_id in (1100, 1101, 1102)
                else "Microsoft-Windows-Security-Auditing"
            )

        event = Event(
            agent_id=self.agent.id,
            source=rule.source,
            severity="warning",
            message="Controlled signature test",
            occurred_at=occurred_at or self.now,
            received_at=received_at or self.now,
            payload={
                "event_id": rule.event_id,
                "log_name": channel,
                "provider": provider,
                "record_id": (
                    record_id
                    if record_id is not None
                    else self.record_id
                ),
                "synthetic": synthetic,
                "event_data": {
                    "TargetSid": (
                        rule.group_sid
                        or "S-1-5-21-1000"
                    ),
                },
            },
        )

        self.db.add(event)
        self.db.flush()

        return event

    def alerts(self):
        return self.db.scalars(
            select(Alert).where(
                Alert.server_id == self.server.id
            )
        ).all()

    def run_detection(self, apply=True, since=None):
        return detect(
            self.db,
            apply=apply,
            since=since,
            server_id=self.server.id,
        )

    def test_all_signatures_create_alerts(self):
        for rule in WINDOWS_SIGNATURES:
            self.add_event(rule)

        counters, created = self.run_detection()

        self.assertEqual(created, 10)
        self.assertEqual(len(self.alerts()), 10)

        for alert in self.alerts():
            self.assertEqual(alert.event_count, 1)
            self.assertEqual(len(alert.evidence_ids), 1)
            self.assertFalse(alert.synthetic)

    def test_evidence_is_preserved(self):
        event = self.add_event(WINDOWS_SIGNATURES[0])

        self.run_detection()

        alert = self.alerts()[0]

        self.assertEqual(
            alert.evidence_ids,
            [str(event.id)],
        )

    def test_repeated_run_does_not_duplicate(self):
        self.add_event(WINDOWS_SIGNATURES[0])

        self.run_detection()
        original_id = self.alerts()[0].id

        _, created = self.run_detection()

        self.assertEqual(created, 0)
        self.assertEqual(len(self.alerts()), 1)
        self.assertEqual(
            self.alerts()[0].id, original_id
        )

    def test_duplicate_event_does_not_duplicate_alert(self):
        for _ in range(2):
            self.add_event(
                WINDOWS_SIGNATURES[0],
                record_id=100,
            )

        _, created = self.run_detection()

        self.assertEqual(created, 1)
        self.assertEqual(len(self.alerts()), 1)

    def test_reused_record_at_new_time(self):
        self.add_event(
            WINDOWS_SIGNATURES[0],
            record_id=100,
        )

        self.add_event(
            WINDOWS_SIGNATURES[0],
            record_id=100,
            occurred_at=self.now + timedelta(seconds=10),
        )

        _, created = self.run_detection()

        self.assertEqual(created, 2)

    def test_synthetic_events_excluded(self):
        self.add_event(
            WINDOWS_SIGNATURES[0],
            synthetic=True,
        )

        _, created = self.run_detection()

        self.assertEqual(created, 0)
        self.assertEqual(self.alerts(), [])

    def test_dry_run_does_not_create_alerts(self):
        self.add_event(WINDOWS_SIGNATURES[0])

        counters, created = self.run_detection(
            apply=False
        )

        self.assertEqual(sum(counters.values()), 1)
        self.assertEqual(created, 0)
        self.assertEqual(self.alerts(), [])

    def test_activation_timestamp(self):
        self.add_event(
            WINDOWS_SIGNATURES[0],
            received_at=self.now - timedelta(days=1),
        )

        self.add_event(
            WINDOWS_SIGNATURES[0],
            received_at=self.now,
        )

        _, created = self.run_detection(
            since=self.now - timedelta(seconds=1)
        )

        self.assertEqual(created, 1)
        self.assertEqual(len(self.alerts()), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
