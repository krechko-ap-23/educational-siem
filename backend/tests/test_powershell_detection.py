import unittest

from app.powershell_detection import detect_powershell


def rule_ids(text):
    return {
        detection.rule_id
        for detection in detect_powershell(text)
    }


class DetectionTests(unittest.TestCase):

    def test_benign_script(self):
        self.assertEqual(
            rule_ids("Get-Date; Get-Service"),
            set(),
        )

    def test_empty_script(self):
        self.assertEqual(rule_ids(""), set())

    def test_none(self):
        self.assertEqual(rule_ids(None), set())

    def test_encoded_command(self):
        self.assertIn(
            "powershell_encoded_command_v1",
            rule_ids("powershell.exe -EncodedCommand TEST"),
        )

    def test_encoded_short_option(self):
        self.assertIn(
            "powershell_encoded_command_v1",
            rule_ids("pwsh -enc TEST"),
        )

    def test_network_download(self):
        self.assertIn(
            "powershell_download_v1",
            rule_ids("Invoke-WebRequest -OutFile test.txt"),
        )

    def test_download_method(self):
        self.assertIn(
            "powershell_download_v1",
            rule_ids("$client.DownloadFile("),
        )

    def test_case_insensitive(self):
        self.assertIn(
            "powershell_download_v1",
            rule_ids("INVOKE-WEBREQUEST -OUTFILE test.txt"),
        )

    def test_defender_indicator(self):
        self.assertIn(
            "powershell_defender_tamper_v1",
            rule_ids(
                "Set-MpPreference -DisableRealtimeMonitoring"
            ),
        )

    def test_defender_read_only(self):
        self.assertEqual(
            rule_ids("Get-MpPreference"),
            set(),
        )

    def test_logging_indicator(self):
        self.assertIn(
            "powershell_logging_tamper_v1",
            rule_ids(
                "Set-ItemProperty -Name EnableScriptBlockLogging"
            ),
        )

    def test_download_without_execution(self):
        ids = rule_ids("Invoke-WebRequest -OutFile test.txt")

        self.assertIn("powershell_download_v1", ids)
        self.assertNotIn("powershell_download_execute_v1", ids)

    def test_execution_without_download(self):
        self.assertNotIn(
            "powershell_download_execute_v1",
            rule_ids("Invoke-Expression"),
        )

    def test_combined_indicators(self):
        script = "Invoke-WebRequest -OutFile test.txt\nInvoke-Expression"

        self.assertIn(
            "powershell_download_execute_v1",
            rule_ids(script),
        )

    def test_comment_only(self):
        self.assertEqual(
            rule_ids("# Invoke-WebRequest"),
            set(),
        )

    def test_unique_rules(self):
        results = detect_powershell(
            "Invoke-WebRequest -OutFile a.txt\nInvoke-WebRequest -OutFile b.txt"
        )

        self.assertEqual(len(results), 1)



    def test_collector_post(self):
        self.assertEqual(
            rule_ids(
                "Invoke-RestMethod -Uri $url -Method POST"
            ),
            set(),
        )

    def test_rest_get(self):
        self.assertIn(
            "powershell_download_v1",
            rule_ids(
                "Invoke-RestMethod -Method GET"
            ),
        )

    def test_rest_quoted_get(self):
        self.assertIn(
            "powershell_download_v1",
            rule_ids(
                "Invoke-RestMethod -Method 'GET'"
            ),
        )

    def test_web_request_without_outfile(self):
        self.assertEqual(
            rule_ids("Invoke-WebRequest -Uri $url"),
            set(),
        )

    def test_bits_transfer(self):
        self.assertIn(
            "powershell_download_v1",
            rule_ids("Start-BitsTransfer"),
        )


if __name__ == "__main__":
    unittest.main()
