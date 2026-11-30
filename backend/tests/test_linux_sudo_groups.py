import unittest

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.linux_sudo_groups import find_sudo_groups

from app.linux_sudo_detection import (
    SUDO_ROOT_COMMAND,
    SUDO_ACCESS_DENIED,
    SUDO_FAILED_AUTH,
    SUDO_FAILED_THEN_ROOT,
)


class LinuxSudoGroupTests(unittest.TestCase):

    def setUp(self):
        self.start = datetime(
            2026, 11, 30, tzinfo=timezone.utc
        )
        self.counter = 0

    def event(
        self,
        seconds,
        kind="sudo_authentication_failure",
        server="server-1",
        agent="agent-1",
        **changes,
    ):
        self.counter += 1

        payload = {
            "service": "sudo",
            "identifier": "sudo",
            "journal_stream": "sudo",
            "synthetic": False,
            "journal_cursor": f"cursor-{self.counter}",
            "username": "alice",
            "event_type": kind,
            "outcome": "failure",
        }

        if kind == "sudo_session_opened":
            payload.update(
                outcome="success",
                target_user="root",
                target_uid="0",
            )

        elif kind == "sudo_command":
            payload.update(
                outcome="accepted",
                target_user="root",
            )

        elif kind == "sudo_access_denied":
            payload["outcome"] = "denied"

        payload.update(changes)

        timestamp = self.start + timedelta(
            seconds=seconds
        )

        return SimpleNamespace(
            id=str(self.counter),
            agent_id=agent,
            source="linux.journald",
            payload=payload,
            occurred_at=timestamp,
            received_at=timestamp,
        ), server

    def rules(self, rows):
        return [
            key[1]
            for key, evidence in find_sudo_groups(rows)
        ]

    def failures(self):
        return [
            self.event(0),
            self.event(30),
            self.event(60),
        ]

    def test_signatures(self):
        rows = [
            self.event(0, "sudo_command"),
            self.event(1, "sudo_access_denied"),
        ]

        self.assertCountEqual(
            self.rules(rows),
            [SUDO_ROOT_COMMAND, SUDO_ACCESS_DENIED],
        )

    def test_threshold(self):
        self.assertEqual(
            self.rules(self.failures()),
            [SUDO_FAILED_AUTH],
        )

    def test_two_failures(self):
        self.assertEqual(
            self.rules(self.failures()[:2]), []
        )

    def test_exact_boundary(self):
        rows = [
            self.event(0),
            self.event(60),
            self.event(120),
        ]

        self.assertEqual(
            self.rules(rows), [SUDO_FAILED_AUTH]
        )

    def test_outside_window(self):
        rows = [
            self.event(0),
            self.event(60),
            self.event(121),
        ]

        self.assertEqual(self.rules(rows), [])

    def test_duplicate_cursor(self):
        first = self.event(0)
        second = self.event(30)

        duplicate = self.event(
            31,
            journal_cursor=second[0].payload[
                "journal_cursor"
            ],
        )

        self.assertEqual(
            self.rules([first, second, duplicate]),
            [],
        )

    def test_stream_isolation(self):
        for changes in (
            {"server": "server-2"},
            {"agent": "agent-2"},
            {"username": "bob"},
        ):
            with self.subTest(changes=changes):
                rows = [
                    self.event(0),
                    self.event(30),
                    self.event(60, **changes),
                ]

                self.assertEqual(self.rules(rows), [])

    def test_sequence(self):
        rows = self.failures() + [
            self.event(90, "sudo_session_opened")
        ]

        groups = find_sudo_groups(rows)

        self.assertEqual(
            self.rules(rows),
            [SUDO_FAILED_AUTH, SUDO_FAILED_THEN_ROOT],
        )

        self.assertEqual(len(groups[1][1]), 4)

    def test_sequence_expired(self):
        rows = self.failures() + [
            self.event(361, "sudo_session_opened")
        ]

        self.assertEqual(
            self.rules(rows), [SUDO_FAILED_AUTH]
        )

    def test_repeated_session(self):
        rows = self.failures() + [
            self.event(90, "sudo_session_opened"),
            self.event(100, "sudo_session_opened"),
        ]

        self.assertEqual(
            self.rules(rows),
            [SUDO_FAILED_AUTH, SUDO_FAILED_THEN_ROOT],
        )

    def test_continuing_failures(self):
        rows = self.failures() + [
            self.event(70),
            self.event(80),
        ]

        self.assertEqual(
            self.rules(rows), [SUDO_FAILED_AUTH]
        )

    def test_independent_series(self):
        rows = self.failures() + [
            self.event(300),
            self.event(330),
            self.event(360),
        ]

        self.assertEqual(
            self.rules(rows),
            [SUDO_FAILED_AUTH, SUDO_FAILED_AUTH],
        )

    def test_input_order(self):
        rows = self.failures() + [
            self.event(90, "sudo_session_opened")
        ]

        self.assertEqual(
            find_sudo_groups(rows),
            find_sudo_groups(list(reversed(rows))),
        )


if __name__ == "__main__":
    unittest.main()
