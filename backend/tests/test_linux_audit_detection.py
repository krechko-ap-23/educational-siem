import unittest

from app.linux_audit_detection import matching_rules
from app.rule_catalog import ALL_RULES


class LinuxAuditDetectionTests(unittest.TestCase):

    def payload(self, **changes):
        result = {
            "synthetic": False,
            "service": "auditd",
            "event_type": "file_change",
            "outcome": "success",
            "audit_key": "siem_identity_change",
            "audit_category": "identity_management",
            "paths": ["/etc/passwd"],
            "syscall": "rename",
        }

        result.update(changes)
        return result

    def rules(self, payload, source="linux.auditd"):
        return [
            rule.id
            for rule in matching_rules(source, payload)
        ]

    def test_all_five_signatures(self):
        cases = [
            (
                "siem_identity_change",
                "identity_management",
                "/etc/shadow",
                "linux_identity_change_v1",
            ),
            (
                "siem_sudo_config",
                "privilege_configuration",
                "/etc/sudoers.d/test",
                "linux_sudo_config_change_v1",
            ),
            (
                "siem_ssh_config",
                "ssh_configuration",
                "/etc/ssh/sshd_config",
                "linux_ssh_config_change_v1",
            ),
            (
                "siem_systemd_config",
                "service_configuration",
                "/etc/systemd/system/test.service",
                "linux_systemd_config_change_v1",
            ),
            (
                "siem_audit_config",
                "audit_configuration",
                "/etc/audit/rules.d/test.rules",
                "linux_audit_config_change_v1",
            ),
        ]

        for key, category, path, expected in cases:
            with self.subTest(rule=expected):
                self.assertEqual(
                    self.rules(self.payload(
                        audit_key=key,
                        audit_category=category,
                        paths=[path],
                    )),
                    [expected],
                )

    def test_rename_secondary_path(self):
        self.assertEqual(
            self.rules(self.payload(
                paths=["/etc/passwd+", "/etc/passwd"]
            )),
            ["linux_identity_change_v1"],
        )

    def test_open_for_monitored_access(self):
        self.assertEqual(
            self.rules(self.payload(syscall="openat")),
            ["linux_identity_change_v1"],
        )

    def test_synthetic_events_excluded(self):
        self.assertEqual(
            self.rules(self.payload(synthetic=True)),
            [],
        )

    def test_missing_synthetic_excluded(self):
        payload = self.payload()
        del payload["synthetic"]
        self.assertEqual(self.rules(payload), [])

    def test_wrong_source(self):
        self.assertEqual(
            self.rules(self.payload(), "windows.security"),
            [],
        )

    def test_failed_operation(self):
        self.assertEqual(
            self.rules(self.payload(outcome="failure")),
            [],
        )

    def test_wrong_category(self):
        self.assertEqual(
            self.rules(self.payload(
                audit_category="ssh_configuration"
            )),
            [],
        )

    def test_unknown_key(self):
        self.assertEqual(
            self.rules(self.payload(
                audit_key="unknown_key"
            )),
            [],
        )

    def test_unrelated_path(self):
        self.assertEqual(
            self.rules(self.payload(
                paths=["/tmp/passwd"]
            )),
            [],
        )

    def test_directory_boundary(self):
        self.assertEqual(
            self.rules(self.payload(
                audit_key="siem_sudo_config",
                audit_category="privilege_configuration",
                paths=["/etc/sudoers.d-fake/test"],
            )),
            [],
        )

    def test_parent_traversal(self):
        self.assertEqual(
            self.rules(self.payload(
                audit_key="siem_audit_config",
                audit_category="audit_configuration",
                paths=["/etc/audit/../passwd"],
            )),
            [],
        )

    def test_missing_and_invalid_paths(self):
        for paths in (None, [], "/etc/passwd", [None]):
            with self.subTest(paths=paths):
                self.assertEqual(
                    self.rules(self.payload(paths=paths)),
                    [],
                )

    def test_wrong_service(self):
        self.assertEqual(
            self.rules(self.payload(service="ssh")),
            [],
        )

    def test_wrong_event_type(self):
        self.assertEqual(
            self.rules(self.payload(
                event_type="authentication_failure"
            )),
            [],
        )

    def test_unique_catalog_ids(self):
        ids = [rule.id for rule in ALL_RULES]
        self.assertEqual(len(ids), len(set(ids)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
