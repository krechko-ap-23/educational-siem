import unittest
from copy import deepcopy

from app.openssh_normalizer import normalize_openssh_event


class OpenSSHNormalizerTests(unittest.TestCase):

    def payload(self, message):
        return {
            "event_id": 4,
            "provider": "OpenSSH",
            "log_name": "OpenSSH/Operational",
            "record_id": 100,
            "synthetic": False,
            "event_data": {
                "process": "sshd",
                "payload": message,
            },
        }

    def normalize(self, message):
        return normalize_openssh_event(
            self.payload(message)
        )

    def test_failed_password(self):
        result = self.normalize(
            "Failed password for test from "
            "192.168.56.105 port 44000 ssh2"
        )

        self.assertEqual(
            result["event_type"],
            "authentication_failure",
        )
        self.assertEqual(result["outcome"], "failure")
        self.assertEqual(result["username"], "test")
        self.assertEqual(result["auth_method"], "password")

    def test_invalid_user_failed_password(self):
        result = self.normalize(
            "Failed password for invalid user siem-test "
            "from 192.168.56.105 port 44000 ssh2"
        )

        self.assertEqual(
            result["username"], "siem-test"
        )
        self.assertEqual(result["outcome"], "failure")

    def test_accepted_password(self):
        result = self.normalize(
            "Accepted password for test from "
            "192.168.56.105 port 44000 ssh2"
        )

        self.assertEqual(
            result["event_type"],
            "authentication_success",
        )
        self.assertEqual(result["outcome"], "success")
        self.assertEqual(result["auth_method"], "password")

    def test_accepted_public_key(self):
        result = self.normalize(
            "Accepted publickey for test from "
            "192.168.56.105 port 44000 ssh2: "
            "ED25519 SHA256:test"
        )

        self.assertEqual(
            result["outcome"], "success"
        )
        self.assertEqual(
            result["auth_method"], "publickey"
        )

    def test_invalid_user_is_not_authentication_failure(self):
        result = self.normalize(
            "Invalid user test from "
            "192.168.56.105 port 44000"
        )

        self.assertEqual(
            result["event_type"], "ssh_invalid_user"
        )
        self.assertNotIn("outcome", result)

    def test_connection_closed(self):
        result = self.normalize(
            "Connection closed by invalid user test "
            "192.168.56.105 port 44000 [preauth]"
        )

        self.assertEqual(
            result["event_type"], "ssh_connection_closed"
        )
        self.assertNotIn("outcome", result)

    def test_disconnected(self):
        result = self.normalize(
            "Disconnected from user test "
            "192.168.56.105 port 44000"
        )

        self.assertEqual(
            result["event_type"], "ssh_disconnected"
        )

    def test_server_listening(self):
        result = self.normalize(
            "Server listening on 0.0.0.0 port 22."
        )

        self.assertEqual(
            result["event_type"], "ssh_server_listening"
        )

    def test_invalid_ip(self):
        result = self.normalize(
            "Failed password for test from "
            "invalid-ip port 44000 ssh2"
        )

        self.assertEqual(result["event_type"], "ssh_log")
        self.assertNotIn("src_ip", result)

    def test_invalid_port(self):
        result = self.normalize(
            "Failed password for test from "
            "192.168.56.105 port 70000 ssh2"
        )

        self.assertEqual(result["event_type"], "ssh_log")
        self.assertNotIn("outcome", result)

    def test_ipv6(self):
        result = self.normalize(
            "Accepted password for test from "
            "2001:db8::1 port 44000 ssh2"
        )

        self.assertEqual(
            result["src_ip"], "2001:db8::1"
        )

    def test_mapped_ipv6(self):
        result = self.normalize(
            "Accepted password for test from "
            "::ffff:192.168.56.105 port 44000 ssh2"
        )

        self.assertEqual(
            result["src_ip"], "192.168.56.105"
        )

    def test_wrong_provider(self):
        payload = self.payload("Unknown message")
        payload["provider"] = "OtherProvider"

        self.assertEqual(
            normalize_openssh_event(payload),
            payload,
        )

    def test_wrong_process(self):
        payload = self.payload("Unknown message")
        payload["event_data"]["process"] = "other"

        self.assertEqual(
            normalize_openssh_event(payload),
            payload,
        )

    def test_wrong_channel(self):
        payload = self.payload("Unknown message")
        payload["log_name"] = "Application"

        self.assertEqual(
            normalize_openssh_event(payload),
            payload,
        )

    def test_original_payload_preserved(self):
        payload = self.payload(
            "Accepted password for test from "
            "192.168.56.105 port 44000 ssh2"
        )

        original = deepcopy(payload)

        result = normalize_openssh_event(payload)

        self.assertEqual(payload, original)
        self.assertEqual(
            result["event_data"], original["event_data"]
        )

    def test_synthetic_flag_preserved(self):
        payload = self.payload("Unknown message")
        payload["synthetic"] = True

        result = normalize_openssh_event(payload)

        self.assertTrue(result["synthetic"])

    def test_idempotency(self):
        result = self.normalize(
            "Accepted password for test from "
            "192.168.56.105 port 44000 ssh2"
        )

        self.assertEqual(
            normalize_openssh_event(result),
            result,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
