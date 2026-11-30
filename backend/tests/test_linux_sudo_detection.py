import unittest

from app.linux_sudo_detection import (
    classify_sudo_event,
    matching_rules,
    SUDO_ROOT_COMMAND,
    SUDO_ACCESS_DENIED,
)


class LinuxSudoDetectionTests(unittest.TestCase):

    def payload(self, **changes):
        result = {
            "service": "sudo",
            "identifier": "sudo",
            "journal_stream": "sudo",
            "synthetic": False,
            "journal_cursor": "test-cursor-1",
            "username": "siemadmin",
            "event_type": "sudo_command",
            "target_user": "root",
            "outcome": "accepted",
        }
        result.update(changes)
        return result

    def test_root_command(self):
        self.assertEqual(
            matching_rules("linux.journald", self.payload()),
            [SUDO_ROOT_COMMAND],
        )

    def test_non_root_command(self):
        self.assertEqual(
            matching_rules(
                "linux.journald",
                self.payload(target_user="nobody"),
            ),
            [],
        )

    def test_access_denied(self):
        self.assertEqual(
            matching_rules(
                "linux.journald",
                self.payload(
                    event_type="sudo_access_denied",
                    outcome="denied",
                ),
            ),
            [SUDO_ACCESS_DENIED],
        )

    def test_authentication_failure(self):
        self.assertEqual(
            classify_sudo_event(
                "linux.journald",
                self.payload(
                    event_type="sudo_authentication_failure",
                    outcome="failure",
                ),
            ),
            "authentication_failure",
        )

    def test_root_session(self):
        self.assertEqual(
            classify_sudo_event(
                "linux.journald",
                self.payload(
                    event_type="sudo_session_opened",
                    outcome="success",
                    target_uid="0",
                ),
            ),
            "root_session",
        )

    def test_non_root_session(self):
        self.assertIsNone(
            classify_sudo_event(
                "linux.journald",
                self.payload(
                    event_type="sudo_session_opened",
                    outcome="success",
                    target_uid="1000",
                ),
            )
        )

    def test_password_summary_excluded(self):
        self.assertIsNone(
            classify_sudo_event(
                "linux.journald",
                self.payload(
                    event_type="sudo_authentication_summary",
                    outcome="failure",
                ),
            )
        )

    def test_session_closed_excluded(self):
        self.assertIsNone(
            classify_sudo_event(
                "linux.journald",
                self.payload(event_type="sudo_session_closed"),
            )
        )

    def test_wrong_source(self):
        self.assertIsNone(
            classify_sudo_event("linux.auditd", self.payload())
        )

    def test_synthetic_excluded(self):
        self.assertIsNone(
            classify_sudo_event(
                "linux.journald",
                self.payload(synthetic=True),
            )
        )

    def test_missing_synthetic(self):
        payload = self.payload()
        del payload["synthetic"]
        self.assertIsNone(
            classify_sudo_event("linux.journald", payload)
        )

    def test_missing_username(self):
        self.assertIsNone(
            classify_sudo_event(
                "linux.journald",
                self.payload(username=None),
            )
        )

    def test_missing_cursor(self):
        self.assertIsNone(
            classify_sudo_event(
                "linux.journald",
                self.payload(journal_cursor=None),
            )
        )

    def test_wrong_service(self):
        self.assertIsNone(
            classify_sudo_event(
                "linux.journald",
                self.payload(service="ssh"),
            )
        )

    def test_wrong_identifier(self):
        self.assertIsNone(
            classify_sudo_event(
                "linux.journald",
                self.payload(identifier="sshd"),
            )
        )

    def test_wrong_stream(self):
        self.assertIsNone(
            classify_sudo_event(
                "linux.journald",
                self.payload(journal_stream="ssh"),
            )
        )

    def test_wrong_outcome(self):
        self.assertIsNone(
            classify_sudo_event(
                "linux.journald",
                self.payload(outcome="failure"),
            )
        )

    def test_invalid_payload(self):
        self.assertIsNone(
            classify_sudo_event("linux.journald", None)
        )


if __name__ == "__main__":
    unittest.main()
