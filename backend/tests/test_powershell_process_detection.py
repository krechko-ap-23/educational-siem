import unittest

from app.powershell_process_detection import (
    detect_encoded_process,
)


class ProcessDetectionTests(unittest.TestCase):

    def setUp(self):
        self.payload = {
            "event_id": 4688,
            "provider":
                "Microsoft-Windows-Security-Auditing",
            "log_name": "Security",
            "synthetic": False,
            "event_data": {
                "NewProcessName":
                    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "CommandLine":
                    "powershell.exe -EncodedCommand TEST",
            },
        }

    def detect(self, source="windows.security"):
        return detect_encoded_process(
            source, self.payload
        )

    def test_encoded_command(self):
        self.assertTrue(self.detect())

    def test_short_option(self):
        self.payload["event_data"]["CommandLine"] = (
            "powershell.exe -enc TEST"
        )
        self.assertTrue(self.detect())

    def test_case_insensitive(self):
        self.payload["event_data"]["CommandLine"] = (
            "powershell.exe -ENCODEDCOMMAND TEST"
        )
        self.assertTrue(self.detect())

    def test_powershell_core(self):
        self.payload["event_data"]["NewProcessName"] = (
            r"C:\Program Files\PowerShell\7\pwsh.exe"
        )
        self.assertTrue(self.detect())

    def test_regular_command(self):
        self.payload["event_data"]["CommandLine"] = (
            "powershell.exe -Command Get-Date"
        )
        self.assertFalse(self.detect())

    def test_different_process(self):
        self.payload["event_data"]["NewProcessName"] = (
            r"C:\Windows\System32\notepad.exe"
        )
        self.assertFalse(self.detect())

    def test_missing_command_line(self):
        del self.payload["event_data"]["CommandLine"]
        self.assertFalse(self.detect())

    def test_wrong_provider(self):
        self.payload["provider"] = "Unknown"
        self.assertFalse(self.detect())

    def test_wrong_channel(self):
        self.payload["log_name"] = "Application"
        self.assertFalse(self.detect())

    def test_wrong_source(self):
        self.assertFalse(self.detect("windows.system"))

    def test_wrong_event_id(self):
        self.payload["event_id"] = 4689
        self.assertFalse(self.detect())

    def test_synthetic_event(self):
        self.payload["synthetic"] = True
        self.assertFalse(self.detect())


if __name__ == "__main__":
    unittest.main()
