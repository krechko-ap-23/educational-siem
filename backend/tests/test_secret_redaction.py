import unittest
from copy import deepcopy

from app.secret_redaction import redact_secrets


TOKEN = "siem_agent_" + "A" * 43


class SecretRedactionTests(unittest.TestCase):

    def test_agent_token(self):
        self.assertEqual(
            redact_secrets(TOKEN),
            "[REDACTED]",
        )

    def test_token_inside_message(self):
        self.assertEqual(
            redact_secrets("Token: " + TOKEN),
            "Token: [REDACTED]",
        )

    def test_bearer_token(self):
        self.assertEqual(
            redact_secrets("Bearer " + TOKEN),
            "Bearer [REDACTED]",
        )

    def test_generic_bearer(self):
        self.assertEqual(
            redact_secrets("Bearer example.secret.value"),
            "Bearer [REDACTED]",
        )

    def test_nested_payload(self):
        result = redact_secrets({
            "event_data": {
                "Payload": "Token: " + TOKEN
            }
        })

        self.assertEqual(
            result["event_data"]["Payload"],
            "Token: [REDACTED]",
        )

    def test_sensitive_keys(self):
        for key in (
            "password", "token", "api_key",
            "client_secret", "Authorization",
        ):
            with self.subTest(key=key):
                self.assertEqual(
                    redact_secrets({key: "secret"}),
                    {key: "[REDACTED]"},
                )

    def test_list(self):
        self.assertEqual(
            redact_secrets([TOKEN, 42, False, None]),
            ["[REDACTED]", 42, False, None],
        )

    def test_regular_message(self):
        message = "Accepted password for test user"

        self.assertEqual(
            redact_secrets(message),
            message,
        )

    def test_preserve_event_fields(self):
        payload = {
            "event_id": 4104,
            "record_id": 100,
            "synthetic": False,
            "src_ip": "192.168.56.105",
        }

        self.assertEqual(
            redact_secrets(payload),
            payload,
        )

    def test_original_not_modified(self):
        payload = {"nested": {"token": TOKEN}}
        original = deepcopy(payload)

        redact_secrets(payload)

        self.assertEqual(payload, original)

    def test_idempotency(self):
        result = redact_secrets({
            "message": "Bearer " + TOKEN
        })

        self.assertEqual(
            redact_secrets(result),
            result,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
