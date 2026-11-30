import unittest
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select, text

from app.database import SessionLocal
from app.models import Agent, Server, Event, Alert
from app.ssh_sequence_correlate import (
    RULE_ID,
    detect,
    find_sequences,
)


class SSHSequenceTests(unittest.TestCase):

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
            Server(hostname="ssh-sequence-" + uuid4().hex)
            for _ in range(2)
        ]

        self.db.add_all(self.servers)
        self.db.flush()

        self.agents = [
            Agent(
                server_id=server.id,
                name="ssh-sequence-test",
            )
            for server in self.servers
        ]

        self.db.add_all(self.agents)
        self.db.flush()

        self.now = datetime.now(timezone.utc)
        self.record = 0

    def add_event(
        self,
        offset,
        outcome="failure",
        source="windows.openssh",
        username="test-user",
        ip="192.168.56.105",
        server=0,
        synthetic=False,
        record_id=None,
        received_offset=None,
    ):
        self.record += 1

        payload = {
            "service": "ssh",
            "event_type": (
                "authentication_success"
                if outcome == "success"
                else "authentication_failure"
            ),
            "outcome": outcome,
            "username": username,
            "src_ip": ip,
            "auth_method": "password",
            "synthetic": synthetic,
        }

        if source == "windows.openssh":
            payload.update({
                "log_name": "OpenSSH/Operational",
                "record_id": (
                    record_id
                    if record_id is not None
                    else self.record
                ),
            })

        event = Event(
            agent_id=self.agents[server].id,
            source=source,
            severity="warning",
            message="Controlled SSH sequence test",
            occurred_at=self.now + timedelta(
                seconds=offset
            ),
            received_at=self.now + timedelta(
                seconds=(
                    offset
                    if received_offset is None
                    else received_offset
                )
            ),
            payload=payload,
        )

        self.db.add(event)
        self.db.flush()

        return event

    def failures(
        self,
        offsets=(0, 20, 40, 60, 80),
        **kwargs,
    ):
        return [
            self.add_event(offset, **kwargs)
            for offset in offsets
        ]

    def success(self, offset=100, **kwargs):
        return self.add_event(
            offset,
            outcome="success",
            **kwargs,
        )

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

    def test_windows_sequence(self):
        self.failures()
        self.success()
        self.assertEqual(len(self.sequences()), 1)

    def test_linux_sequence(self):
        self.failures(source="linux.journald")
        self.success(source="linux.journald")
        self.assertEqual(len(self.sequences()), 1)

    def test_four_failures_not_enough(self):
        self.failures(offsets=(0, 20, 40, 60))
        self.success()
        self.assertEqual(self.sequences(), [])

    def test_no_success(self):
        self.failures()
        self.assertEqual(self.sequences(), [])

    def test_different_ip(self):
        self.failures()
        self.success(ip="192.168.56.106")
        self.assertEqual(self.sequences(), [])

    def test_different_username(self):
        self.failures()
        self.success(username="other-user")
        self.assertEqual(self.sequences(), [])

    def test_different_server(self):
        self.failures()
        self.success(server=1)
        self.assertEqual(self.sequences(), [])

    def test_different_source(self):
        self.failures()
        self.success(source="linux.journald")
        self.assertEqual(self.sequences(), [])

    def test_failures_outside_window(self):
        self.failures(offsets=(0, 40, 80, 120, 160))
        self.success(offset=180)
        self.assertEqual(self.sequences(), [])

    def test_success_outside_window(self):
        self.failures()
        self.success(offset=381)
        self.assertEqual(self.sequences(), [])

    def test_exact_failure_boundary(self):
        self.failures(offsets=(0, 30, 60, 90, 120))
        self.success(offset=140)
        self.assertEqual(len(self.sequences()), 1)

    def test_exact_success_boundary(self):
        self.failures()
        self.success(offset=380)
        self.assertEqual(len(self.sequences()), 1)

    def test_success_before_failures(self):
        self.success(offset=-10)
        self.failures()
        self.assertEqual(self.sequences(), [])

    def test_synthetic_failures_excluded(self):
        self.failures(synthetic=True)
        self.success()
        self.assertEqual(self.sequences(), [])

    def test_synthetic_success_excluded(self):
        self.failures()
        self.success(synthetic=True)
        self.assertEqual(self.sequences(), [])

    def test_duplicate_failure(self):
        self.failures(offsets=(0, 20, 40, 60))

        self.add_event(
            60,
            record_id=4,
        )

        self.success()
        self.assertEqual(self.sequences(), [])

    def test_repeated_success(self):
        self.failures()
        self.success(offset=100)
        self.success(offset=120)
        self.assertEqual(len(self.sequences()), 1)

    def test_intermediate_success(self):
        self.failures(offsets=(0, 20, 40))
        self.success(offset=50)
        self.failures(offsets=(60, 80))
        self.success(offset=100)
        self.assertEqual(self.sequences(), [])

    def test_alert_evidence(self):
        failures = self.failures()
        success = self.success()

        _, created = self.run_detection()
        alerts = self.alerts()

        self.assertEqual(created, 1)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_count, 6)
        self.assertFalse(alerts[0].synthetic)

        self.assertEqual(
            alerts[0].evidence_ids,
            [str(e.id) for e in failures]
            + [str(success.id)],
        )

    def test_repeated_detection(self):
        self.failures()
        self.success()

        self.run_detection()
        original_id = self.alerts()[0].id

        _, created = self.run_detection()

        self.assertEqual(created, 0)
        self.assertEqual(len(self.alerts()), 1)
        self.assertEqual(
            self.alerts()[0].id, original_id
        )

    def test_dry_run(self):
        self.failures()
        self.success()

        rows, created = self.run_detection(
            apply=False
        )

        self.assertEqual(len(rows), 1)
        self.assertEqual(created, 0)
        self.assertEqual(self.alerts(), [])

    def test_late_arriving_failure(self):
        self.failures(offsets=(0, 20, 40, 60))
        self.success(offset=100)

        self.assertEqual(self.sequences(), [])

        self.add_event(
            80,
            received_offset=150,
        )

        rows, created = self.run_detection(
            since=self.now + timedelta(seconds=140)
        )

        self.assertEqual(len(rows), 1)
        self.assertEqual(created, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
