import unittest
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import select, text

from app.database import SessionLocal, database_url
from app.models import Agent, Event, Server, Alert
from app.ssh_real_correlate import (
    FIND_WINDOWS,
    RULE_ID,
    apply_rule,
)


class RealSSHCorrelationTests(unittest.TestCase):

    def setUp(self):
        if database_url.database != "siem_windows_test":
            raise RuntimeError(
                "Tests must use siem_windows_test database"
            )

        self.db = SessionLocal()
        self.addCleanup(self.db.close)
        self.addCleanup(self.db.rollback)

        self.servers = [
            Server(hostname="ssh-test-" + uuid4().hex)
            for _ in range(2)
        ]

        self.db.add_all(self.servers)
        self.db.flush()

        self.agents = [
            Agent(server_id=server.id, name="ssh-test-agent")
            for server in self.servers
        ]

        self.db.add_all(self.agents)
        self.db.flush()

        self.record_counter = 0
        self.base = datetime(
            2026, 11, 24, tzinfo=timezone.utc
        )

    def add_attempts(
        self,
        offsets,
        source="windows.openssh",
        src_ip="192.168.56.105",
        server=0,
        synthetic=False,
        outcome="failure",
        record_id=None,
    ):
        for offset in offsets:
            self.record_counter += 1

            payload = {
                "event_type": (
                    "authentication_failure"
                    if outcome == "failure"
                    else "authentication_success"
                ),
                "service": "ssh",
                "outcome": outcome,
                "src_ip": src_ip,
                "username": "siem-test",
                "synthetic": synthetic,
            }

            if source == "windows.openssh":
                payload.update({
                    "log_name": "OpenSSH/Operational",
                    "event_id": 4,
                    "record_id": (
                        record_id
                        if record_id is not None
                        else self.record_counter
                    ),
                })

            self.db.add(Event(
                agent_id=self.agents[server].id,
                occurred_at=self.base + timedelta(
                    seconds=offset
                ),
                severity="warning",
                source=source,
                message="Controlled SSH test event",
                payload=payload,
            ))

        self.db.flush()

    def scoped_query(self):
        return text(
            "SELECT * FROM ("
            + FIND_WINDOWS.text
            + ") AS candidate "
            "WHERE server_id IN (:server1, :server2)"
        ).bindparams(threshold=5, window_seconds=120, parameters_since=None).bindparams(
            server1=self.servers[0].id,
            server2=self.servers[1].id,
        )

    def get_windows(self):
        self.db.flush()

        return self.db.execute(
            self.scoped_query()
        ).mappings().all()

    def run_correlation(self):
        self.db.flush()

        with (
            patch(
                "app.ssh_real_correlate.FIND_WINDOWS",
                self.scoped_query(),
            ),
            patch(
                "app.ssh_real_correlate.SessionLocal"
            ) as sessions,
        ):
            sessions.begin.return_value = nullcontext(
                self.db
            )

            apply_rule()

        self.db.flush()
        self.db.expire_all()

    def get_alerts(self):
        return self.db.scalars(
            select(Alert).where(
                Alert.rule_id == RULE_ID,
                Alert.server_id.in_([
                    server.id for server in self.servers
                ]),
            )
        ).all()

    def test_four_windows_attempts_do_not_trigger(self):
        self.add_attempts([0, 20, 40, 60])
        self.assertEqual(self.get_windows(), [])

    def test_five_windows_attempts_trigger(self):
        self.add_attempts([0, 20, 40, 60, 80])

        windows = self.get_windows()

        self.assertEqual(len(windows), 1)
        self.assertEqual(windows[0]["event_count"], 5)

        self.run_correlation()
        alerts = self.get_alerts()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_count, 5)
        self.assertEqual(len(alerts[0].evidence_ids), 5)
        self.assertEqual(alerts[0].src_ip, "192.168.56.105")
        self.assertFalse(alerts[0].synthetic)

    def test_five_linux_attempts_trigger(self):
        self.add_attempts(
            [0, 20, 40, 60, 80],
            source="linux.journald",
        )

        self.run_correlation()
        alerts = self.get_alerts()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_count, 5)

    def test_different_ips_do_not_combine(self):
        self.add_attempts(
            [0, 20, 40],
            src_ip="192.168.56.105",
        )
        self.add_attempts(
            [60, 80],
            src_ip="192.168.56.106",
        )

        self.assertEqual(self.get_windows(), [])

    def test_different_servers_do_not_combine(self):
        self.add_attempts([0, 20, 40], server=0)
        self.add_attempts([60, 80], server=1)

        self.assertEqual(self.get_windows(), [])

    def test_duplicate_windows_record_is_counted_once(self):
        self.add_attempts(
            [0, 20, 40, 60],
            record_id=100,
        )

        self.add_attempts(
            [80, 90, 100],
            record_id=101,
        )

        self.assertEqual(self.get_windows(), [])

    def test_duplicates_do_not_increase_event_count(self):
        self.add_attempts([0, 20, 40, 60, 80])

        self.add_attempts(
            [40],
            record_id=3,
        )

        windows = self.get_windows()

        self.assertEqual(len(windows), 1)
        self.assertEqual(windows[0]["event_count"], 5)
        self.assertEqual(
            len(windows[0]["evidence_ids"]), 5
        )

    def test_synthetic_events_are_excluded(self):
        self.add_attempts(
            [0, 20, 40, 60, 80],
            synthetic=True,
        )

        self.assertEqual(self.get_windows(), [])

    def test_attempts_outside_window_do_not_trigger(self):
        self.add_attempts([0, 40, 80, 120, 160])

        self.assertEqual(self.get_windows(), [])

    def test_successful_authentication_is_excluded(self):
        self.add_attempts(
            [0, 20, 40, 60, 80],
            outcome="success",
        )

        self.assertEqual(self.get_windows(), [])

    def test_repeated_run_does_not_duplicate_alert(self):
        self.add_attempts([0, 20, 40, 60, 80])

        self.run_correlation()

        alerts = self.get_alerts()
        self.assertEqual(len(alerts), 1)
        original_id = alerts[0].id

        self.run_correlation()

        alerts = self.get_alerts()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].id, original_id)
        self.assertEqual(alerts[0].event_count, 5)

    def test_continuation_updates_existing_alert(self):
        self.add_attempts([0, 20, 40, 60, 80])
        self.run_correlation()

        alerts = self.get_alerts()
        self.assertEqual(len(alerts), 1)
        original_id = alerts[0].id

        self.add_attempts([100])
        self.run_correlation()

        alerts = self.get_alerts()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].id, original_id)
        self.assertEqual(alerts[0].event_count, 6)
        self.assertEqual(len(alerts[0].evidence_ids), 6)

    def test_separate_episode_creates_new_alert(self):
        self.add_attempts([0, 20, 40, 60, 80])
        self.run_correlation()

        self.add_attempts([
            600, 620, 640, 660, 680
        ])

        self.run_correlation()

        alerts = self.get_alerts()

        self.assertEqual(len(alerts), 2)
        self.assertTrue(
            all(alert.event_count == 5 for alert in alerts)
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
