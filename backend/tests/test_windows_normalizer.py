import unittest
from copy import deepcopy

from app.windows_normalizer import (
    normalize_windows_event,
    SECURITY_EVENT_TYPES,
    SYSTEM_EVENT_TYPES,
)


class WindowsNormalizerTests(unittest.TestCase):

    def security(self, event_id, **data):
        return {
            "event_id": event_id,
            "log_name": "Security",
            "provider": (
                "Microsoft-Windows-Eventlog"
                if event_id in (1100, 1101, 1102)
                else "Microsoft-Windows-Security-Auditing"
            ),
            "computer": "WINDOWS01",
            "record_id": 100,
            "event_data": data,
        }

    def system(self, event_id, **data):
        return {
            "event_id": event_id,
            "log_name": "System",
            "provider": "Service Control Manager",
            "event_data": data,
        }

    def normalize(self, payload):
        return normalize_windows_event(
            "windows.security", payload
        )

    def test_successful_login(self):
        result = self.normalize(self.security(
            4624,
            TargetUserName="test",
            TargetDomainName="WINDOWS01",
            IpAddress="192.168.56.105",
            IpPort="51234",
            LogonType="3",
        ))

        self.assertEqual(
            result["event_type"],
            "authentication_success",
        )
        self.assertEqual(result["outcome"], "success")
        self.assertEqual(result["username"], "test")
        self.assertEqual(result["logon_type"], 3)
        self.assertEqual(result["src_port"], 51234)

    def test_failed_login(self):
        result = self.normalize(self.security(
            4625,
            TargetUserName="test",
            IpAddress="192.168.56.105",
            Status="0xc000006d",
        ))

        self.assertEqual(
            result["event_type"],
            "authentication_failure",
        )
        self.assertEqual(result["outcome"], "failure")
        self.assertEqual(
            result["src_ip"], "192.168.56.105"
        )

    def test_missing_ip(self):
        result = self.normalize(self.security(
            4625, IpAddress="-", IpPort="-"
        ))

        self.assertNotIn("src_ip", result)
        self.assertNotIn("src_port", result)

    def test_invalid_ip(self):
        result = self.normalize(self.security(
            4625, IpAddress="invalid"
        ))

        self.assertNotIn("src_ip", result)

    def test_ipv4_mapped_ipv6(self):
        result = self.normalize(self.security(
            4625,
            IpAddress="::ffff:192.168.56.105",
        ))

        self.assertEqual(
            result["src_ip"], "192.168.56.105"
        )

    def test_process_creation(self):
        result = self.normalize(self.security(
            4688,
            NewProcessName=r"C:\Windows\test.exe",
            NewProcessId="0x123",
            ProcessId="0x456",
            CommandLine="test.exe",
        ))

        self.assertEqual(
            result["event_type"],
            "process_creation",
        )
        self.assertEqual(result["process_id"], "0x123")
        self.assertEqual(
            result["parent_process_id"], "0x456"
        )

    def test_privileged_logon(self):
        result = self.normalize(self.security(
            4672,
            PrivilegeList="SeDebugPrivilege\nSeBackupPrivilege",
        ))

        self.assertEqual(len(result["privileges"]), 2)

    def test_group_member_added(self):
        result = self.normalize(self.security(
            4732,
            TargetUserName="Administrators",
            TargetSid="S-1-5-32-544",
            MemberSid="S-1-5-21-1000",
        ))

        self.assertEqual(
            result["group_sid"], "S-1-5-32-544"
        )
        self.assertEqual(
            result["group_name"], "Administrators"
        )
        self.assertEqual(
            result["member_sid"], "S-1-5-21-1000"
        )

    def test_service_installation(self):
        result = normalize_windows_event(
            "windows.system",
            self.system(
                7045,
                ServiceName="TestService",
                ImagePath=r"C:\test.exe",
                AccountName="LocalSystem",
            ),
        )

        self.assertEqual(
            result["event_type"], "service_installed"
        )
        self.assertEqual(
            result["service_name"], "TestService"
        )

    def test_service_start_type_changed(self):
        result = normalize_windows_event(
            "windows.system",
            self.system(
                7040,
                param1="TestService",
                param2="Automatic",
                param3="Manual",
                param4="test",
            ),
        )

        self.assertEqual(
            result["previous_start_type"], "Automatic"
        )
        self.assertEqual(
            result["new_start_type"], "Manual"
        )

    def test_all_security_event_types(self):
        for event_id, expected in SECURITY_EVENT_TYPES.items():
            with self.subTest(event_id=event_id):
                result = self.normalize(
                    self.security(event_id)
                )

                self.assertEqual(
                    result["event_type"], expected
                )

    def test_all_system_event_types(self):
        for event_id, expected in SYSTEM_EVENT_TYPES.items():
            with self.subTest(event_id=event_id):
                result = normalize_windows_event(
                    "windows.system",
                    self.system(event_id),
                )

                self.assertEqual(
                    result["event_type"], expected
                )

    def test_unknown_event_preserved(self):
        payload = self.security(99999)
        self.assertEqual(
            self.normalize(payload), payload
        )

    def test_wrong_provider_not_classified(self):
        payload = self.security(4625)
        payload["provider"] = "UnknownProvider"

        self.assertEqual(
            self.normalize(payload), payload
        )

    def test_wrong_channel_not_classified(self):
        payload = self.security(4625)
        payload["log_name"] = "Application"

        self.assertEqual(
            self.normalize(payload), payload
        )

    def test_non_windows_events_unchanged(self):
        payload = {
            "event_type": "authentication_failure",
            "service": "ssh",
        }

        for source in (
            "linux.journald",
            "linux.auditd",
            "windows.openssh",
            "nginx.access",
            "nginx.error",
            "docker.container",
        ):
            with self.subTest(source=source):
                self.assertEqual(
                    normalize_windows_event(
                        source, payload
                    ),
                    payload,
                )

    def test_original_payload_preserved(self):
        payload = self.security(
            4624,
            TargetUserName="test",
        )

        original = deepcopy(payload)
        result = self.normalize(payload)

        self.assertEqual(payload, original)
        self.assertEqual(
            result["event_data"],
            original["event_data"],
        )

    def test_synthetic_flag_preserved(self):
        payload = self.security(4625)
        payload["synthetic"] = True

        self.assertTrue(
            self.normalize(payload)["synthetic"]
        )

    def test_normalization_is_idempotent(self):
        result = self.normalize(
            self.security(4624)
        )

        self.assertEqual(
            self.normalize(result), result
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
