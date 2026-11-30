import unittest
from copy import deepcopy

from app.windows_normalizer import normalize_windows_event


class PowerShellNormalizerTests(unittest.TestCase):

    def setUp(self):
        self.payload = {
            "event_id": 4104,
            "provider": "Microsoft-Windows-PowerShell",
            "log_name": "Microsoft-Windows-PowerShell/Operational",
            "computer": "WINDOWS01",
            "event_data": {
                "ScriptBlockId":
                    "12345678-1234-1234-1234-123456789abc",
                "ScriptBlockText": "Get-Date",
                "MessageNumber": "1",
                "MessageTotal": "1",
                "Path": "",
            },
        }

    def normalize(self, payload=None):
        return normalize_windows_event(
            "windows.powershell",
            self.payload if payload is None else payload,
        )

    def test_script_block(self):
        result = self.normalize()

        self.assertEqual(
            result["event_type"],
            "powershell_script_block",
        )
        self.assertEqual(
            result["script_block_text"],
            "Get-Date",
        )
        self.assertEqual(result["os"], "windows")
        self.assertEqual(result["service"], "powershell")

    def test_single_fragment(self):
        result = self.normalize()

        self.assertTrue(result["fragment_valid"])
        self.assertFalse(result["is_fragmented"])
        self.assertEqual(result["fragment_number"], 1)

    def test_multiple_fragments(self):
        self.payload["event_data"]["MessageNumber"] = "2"
        self.payload["event_data"]["MessageTotal"] = "3"

        result = self.normalize()

        self.assertTrue(result["is_fragmented"])
        self.assertEqual(result["fragment_number"], 2)
        self.assertEqual(result["fragment_total"], 3)

    def test_invalid_fragment(self):
        self.payload["event_data"]["MessageNumber"] = "5"

        result = self.normalize()

        self.assertFalse(result["fragment_valid"])

    def test_wrong_provider(self):
        self.payload["provider"] = "Unknown"

        result = self.normalize()

        self.assertNotIn("event_type", result)

    def test_wrong_channel(self):
        self.payload["log_name"] = "Security"

        result = self.normalize()

        self.assertNotIn("event_type", result)

    def test_module_logging(self):
        self.payload["event_id"] = 4103
        self.payload["event_data"] = {
            "ContextInfo": "Test context",
            "Payload": "Get-Date",
        }

        result = self.normalize()

        self.assertEqual(
            result["event_type"],
            "powershell_module_logging",
        )
        self.assertEqual(
            result["module_payload"],
            "Get-Date",
        )

    def test_original_payload_preserved(self):
        original = deepcopy(self.payload)

        self.normalize()

        self.assertEqual(self.payload, original)

    def test_idempotence(self):
        first = self.normalize()
        second = self.normalize(first)

        self.assertEqual(first, second)

    def test_synthetic_preserved(self):
        self.payload["synthetic"] = True

        self.assertTrue(self.normalize()["synthetic"])

    def test_invalid_script_block_id(self):
        self.payload["event_data"]["ScriptBlockId"] = "invalid"

        self.assertNotIn(
            "script_block_id",
            self.normalize(),
        )

    def test_unknown_event(self):
        self.payload["event_id"] = 40961

        self.assertNotIn(
            "event_type",
            self.normalize(),
        )

    def test_untrusted_derived_fields(self):
        self.payload["script_block_text"] = "fake"
        self.payload["event_type"] = "fake"

        result = self.normalize()

        self.assertEqual(
            result["script_block_text"],
            "Get-Date",
        )


if __name__ == "__main__":
    unittest.main()
