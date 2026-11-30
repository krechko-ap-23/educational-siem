import sys
import unittest
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "linux01"),
)

from sudo_normalizer import (
    normalize_sudo,
    sanitize_sudo_message,
)


class SudoNormalizerTests(unittest.TestCase):

    def test_authentication_failure(self):
        message = (
            "pam_unix(sudo:auth): authentication failure; "
            "logname=siemadmin uid=1000 euid=0 "
            "tty=/dev/pts/0 ruser=siemadmin "
            "rhost= user=siemadmin"
        )

        result = normalize_sudo(message)

        self.assertEqual(
            result["event_type"],
            "sudo_authentication_failure",
        )
        self.assertEqual(result["username"], "siemadmin")
        self.assertEqual(result["outcome"], "failure")

    def test_accepted_command(self):
        result = normalize_sudo(
            "siemadmin : TTY=pts/0 ; PWD=/home/siemadmin ; "
            "USER=root ; COMMAND=/usr/bin/true"
        )

        self.assertEqual(result["event_type"], "sudo_command")
        self.assertEqual(result["target_user"], "root")
        self.assertEqual(result["outcome"], "accepted")
        self.assertEqual(
            result["command_executable"],
            "/usr/bin/true",
        )

    def test_session_opened(self):
        result = normalize_sudo(
            "pam_unix(sudo:session): session opened "
            "for user root(uid=0) by siemadmin(uid=1000)"
        )

        self.assertEqual(
            result["event_type"],
            "sudo_session_opened",
        )
        self.assertEqual(result["username"], "siemadmin")
        self.assertEqual(result["actor_uid"], "1000")
        self.assertEqual(result["target_uid"], "0")

    def test_session_closed(self):
        result = normalize_sudo(
            "pam_unix(sudo:session): session closed for user root"
        )

        self.assertEqual(
            result["event_type"],
            "sudo_session_closed",
        )
        self.assertEqual(result["target_user"], "root")
        self.assertNotIn("username", result)

    def test_password_summary(self):
        result = normalize_sudo(
            "testuser : 3 incorrect password attempts ; "
            "TTY=pts/0 ; PWD=/tmp ; USER=root ; "
            "COMMAND=/usr/bin/true"
        )

        self.assertEqual(
            result["event_type"],
            "sudo_authentication_summary",
        )
        self.assertEqual(result["reported_attempts"], 3)

    def test_access_denied(self):
        result = normalize_sudo(
            "testuser : user NOT in sudoers ; TTY=pts/0 ; "
            "PWD=/tmp ; USER=root ; COMMAND=/usr/bin/true"
        )

        self.assertEqual(
            result["event_type"],
            "sudo_access_denied",
        )
        self.assertEqual(result["outcome"], "denied")

    def test_secret_in_arguments(self):
        message = (
            "siemadmin : TTY=pts/0 ; PWD=/tmp ; "
            "USER=root ; COMMAND=/usr/bin/echo SECRET_TEST_123"
        )

        result = normalize_sudo(message)

        self.assertNotIn("SECRET_TEST_123", str(result))
        self.assertNotIn(
            "SECRET_TEST_123",
            sanitize_sudo_message(message),
        )

    def test_unknown_message(self):
        result = normalize_sudo("Unknown sudo message")

        self.assertEqual(result["event_type"], "sudo_log")
        self.assertNotIn("outcome", result)

    def test_real_event_flag(self):
        result = normalize_sudo("Unknown sudo message")
        self.assertIs(result["synthetic"], False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
