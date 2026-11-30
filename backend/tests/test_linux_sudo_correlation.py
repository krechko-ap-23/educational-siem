import unittest

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.database import SessionLocal
from app.models import Agent, Server, Event, Alert
from app.linux_sudo_correlate import detect

from app.linux_sudo_detection import (
    SUDO_ROOT_COMMAND,
    SUDO_ACCESS_DENIED,
    SUDO_FAILED_AUTH,
    SUDO_FAILED_THEN_ROOT,
)


class LinuxSudoCorrelationTests(unittest.TestCase):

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
            Server(hostname="linux-sudo-" + uuid4().hex)
            for _ in range(2)
        ]

        self.db.add_all(self.servers)
        self.db.flush()

        self.agents = [
            Agent(
                server_id=self.servers[i].id,
                name=f"sudo-agent-{n}",
            )
            for n, i in enumerate([0, 0, 1])
        ]

        self.db.add_all(self.agents)
        self.db.flush()

        self.start = datetime(
            2026, 1, 1, tzinfo=timezone.utc
        )

    def add_event(
        self,
        offset=0,
        kind="sudo_authentication_failure",
        agent=0,
        received_offset=None,
        **changes,
    ):
        payload = {
            "service": "sudo",
            "identifier": "sudo",
            "journal_stream": "sudo",
            "synthetic": False,
            "journal_cursor": uuid4().hex,
            "username": "test-user",
            "event_type": kind,
            "outcome": "failure",
        }

        if kind == "sudo_command":
            payload.update(
                outcome="accepted",
                target_user="root",
                command_executable="/usr/bin/true",
                command_arguments_redacted=True,
            )

        elif kind == "sudo_access_denied":
            payload["outcome"] = "denied"

        elif kind == "sudo_session_opened":
            payload.update(
                outcome="success",
                target_user="root",
                target_uid="0",
            )

        payload.update(changes)

        if received_offset is None:
            received_offset = offset

        event = Event(
            agent_id=self.agents[agent].id,
            source="linux.journald",
            severity="info",
            message="Sudo integration test",
            occurred_at=self.start + timedelta(
                seconds=offset
            ),
            received_at=self.start + timedelta(
                seconds=received_offset
            ),
            payload=payload,
        )

        self.db.add(event)
        self.db.flush()

        return event

    def run_detection(self, apply=True, since=None):
        return detect(
            self.db,
            since=since,
            apply=apply,
            server_id=self.servers[0].id,
        )

    def alerts(self):
        return list(self.db.scalars(
            select(Alert).where(
                Alert.server_id == self.servers[0].id
            )
        ))

    def failures(self):
        return [
            self.add_event(0),
            self.add_event(30),
            self.add_event(60),
        ]

    def test_all_four_rules(self):
        self.failures()
        self.add_event(70, "sudo_command")
        self.add_event(71, "sudo_session_opened")
        self.add_event(80, "sudo_access_denied")

        counters, created, updated = self.run_detection()

        self.assertEqual(created, 4)
        self.assertEqual(updated, 0)

        self.assertEqual(set(counters), {
            SUDO_ROOT_COMMAND,
            SUDO_ACCESS_DENIED,
            SUDO_FAILED_AUTH,
            SUDO_FAILED_THEN_ROOT,
        })

    def test_dry_run(self):
        self.failures()

        counters, created, updated = self.run_detection(
            apply=False
        )

        self.assertEqual(counters[SUDO_FAILED_AUTH], 1)
        self.assertEqual(created, 0)
        self.assertEqual(self.alerts(), [])

    def test_repeated_detection(self):
        self.failures()

        self.assertEqual(self.run_detection()[1], 1)
        self.assertEqual(self.run_detection()[1], 0)
        self.assertEqual(len(self.alerts()), 1)

    def test_threshold_evidence(self):
        events = self.failures()
        self.run_detection()

        alert = self.alerts()[0]

        self.assertEqual(alert.rule_id, SUDO_FAILED_AUTH)
        self.assertEqual(alert.event_count, 3)

        self.assertEqual(
            set(alert.evidence_ids),
            {str(event.id) for event in events},
        )

        self.assertEqual(
            alert.window_start, events[0].occurred_at
        )

        self.assertEqual(
            alert.window_end, events[-1].occurred_at
        )

    def test_sequence_evidence(self):
        events = self.failures()

        events.append(
            self.add_event(100, "sudo_session_opened")
        )

        self.run_detection()

        alert = next(
            a for a in self.alerts()
            if a.rule_id == SUDO_FAILED_THEN_ROOT
        )

        self.assertEqual(alert.event_count, 4)
        self.assertEqual(
            set(alert.evidence_ids),
            {str(event.id) for event in events},
        )

    def test_duplicate_cursor(self):
        self.add_event(0)
        event = self.add_event(30)

        with self.assertRaises(IntegrityError) as error:
            with self.db.begin_nested():
                self.add_event(
                    31,
                    journal_cursor=event.payload["journal_cursor"],
                )

        self.assertEqual(
            error.exception.orig.diag.constraint_name,
            "uq_events_journald_cursor",
        )

        self.assertEqual(self.run_detection()[1], 0)
        self.assertEqual(self.alerts(), [])

    def test_server_isolation(self):
        self.add_event(0)
        self.add_event(30)
        self.add_event(60, agent=2)

        self.assertEqual(self.run_detection()[1], 0)

    def test_agent_isolation(self):
        self.add_event(0)
        self.add_event(30)
        self.add_event(60, agent=1)

        self.assertEqual(self.run_detection()[1], 0)

    def test_user_isolation(self):
        self.add_event(0)
        self.add_event(30)
        self.add_event(60, username="other-user")

        self.assertEqual(self.run_detection()[1], 0)

    def test_invalid_events(self):
        self.add_event(0)
        self.add_event(30, synthetic=True)
        self.add_event(60, journal_stream="ssh")

        self.add_event(
            90,
            "sudo_authentication_summary",
        )

        self.assertEqual(self.run_detection()[1], 0)

    def test_late_event_overlap(self):
        self.add_event(10)
        self.add_event(20)
        self.add_event(30)

        self.assertEqual(self.run_detection()[1], 1)

        self.add_event(0, received_offset=100)

        self.assertEqual(self.run_detection()[1], 0)
        self.assertEqual(len(self.alerts()), 1)

    def test_late_failure_completes_sequence(self):
        self.add_event(0)
        self.add_event(30)
        self.add_event(90, "sudo_session_opened")

        self.assertEqual(self.run_detection()[1], 0)

        self.add_event(60, received_offset=100)

        self.assertEqual(self.run_detection()[1], 2)

    def test_since_filter(self):
        self.failures()

        since = self.start + timedelta(seconds=100)

        self.assertEqual(
            self.run_detection(since=since)[1], 0
        )

    def test_recent_delivery_of_old_event(self):
        self.add_event(0)
        self.add_event(30)
        self.add_event(60, received_offset=200)

        since = self.start + timedelta(seconds=100)

        self.assertEqual(
            self.run_detection(since=since)[1], 1
        )

    def test_independent_series(self):
        self.failures()

        self.add_event(300)
        self.add_event(330)
        self.add_event(360)

        self.assertEqual(self.run_detection()[1], 2)
        self.assertEqual(len(self.alerts()), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
