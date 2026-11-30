import sys
import unittest
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "linux01"),
)

from auditd_once import make_event


class AuditdParserTests(unittest.TestCase):

    def build_event(
        self,
        paths,
        key="siem_file_change",
        success="yes",
    ):
        header = "msg=audit(1796031399.640:247):"

        syscall = (
            f'type=SYSCALL {header} '
            f'syscall=257 success={success} '
            'pid=1044 auid=1000 uid=1000 '
            'comm="bash" exe="/usr/bin/bash" '
            f'key="{key}" SYSCALL=openat'
        )

        lines = [syscall]

        for index, (name, nametype) in enumerate(paths):
            lines.append(
                f'type=PATH {header} '
                f'item={index} name="{name}" '
                f'nametype={nametype}'
            )

        return make_event(
            lines,
            "1796031399.640:247",
            1796031399.640,
        )

    def test_create_file(self):
        event = self.build_event([
            ("/tmp/lab", "PARENT"),
            ("/tmp/lab/new.txt", "CREATE"),
        ])
        payload = event["payload"]

        self.assertEqual(
            payload["path"], "/tmp/lab/new.txt"
        )
        self.assertEqual(
            payload["paths"], ["/tmp/lab/new.txt"]
        )
        self.assertEqual(len(payload["path_records"]), 2)

    def test_modify_file(self):
        event = self.build_event([
            ("/tmp/lab/file.txt", "NORMAL"),
        ])
        self.assertEqual(
            event["payload"]["path"],
            "/tmp/lab/file.txt",
        )

    def test_delete_file(self):
        event = self.build_event([
            ("/tmp/lab/file.txt", "DELETE"),
        ])
        self.assertEqual(
            event["payload"]["path"],
            "/tmp/lab/file.txt",
        )

    def test_rename_file(self):
        event = self.build_event([
            ("/tmp/lab", "PARENT"),
            ("/tmp/lab/old.txt", "DELETE"),
            ("/tmp/lab/new.txt", "CREATE"),
        ])
        self.assertEqual(
            event["payload"]["paths"],
            [
                "/tmp/lab/old.txt",
                "/tmp/lab/new.txt",
            ],
        )

    def test_parent_only(self):
        event = self.build_event([
            ("/tmp/lab", "PARENT"),
        ])
        self.assertIsNone(event["payload"]["path"])
        self.assertEqual(event["payload"]["paths"], [])

    def test_duplicate_paths(self):
        event = self.build_event([
            ("/tmp/lab/file.txt", "NORMAL"),
            ("/tmp/lab/file.txt", "NORMAL"),
        ])
        self.assertEqual(
            event["payload"]["paths"],
            ["/tmp/lab/file.txt"],
        )

    def test_monitoring_categories(self):
        categories = {
            "siem_file_change": "file_integrity",
            "siem_test_file": "file_integrity",
            "siem_identity_change": "identity_management",
            "siem_sudo_config": "privilege_configuration",
            "siem_ssh_config": "ssh_configuration",
            "siem_systemd_config": "service_configuration",
            "siem_audit_config": "audit_configuration",
        }

        for key, category in categories.items():
            with self.subTest(key=key):
                event = self.build_event(
                    [("/tmp/test-file", "NORMAL")],
                    key=key,
                )

                self.assertIsNotNone(event)
                self.assertEqual(
                    event["payload"]["audit_key"], key
                )
                self.assertEqual(
                    event["payload"]["audit_category"],
                    category,
                )

    def test_unknown_key(self):
        event = self.build_event(
            [("/tmp/lab/file.txt", "NORMAL")],
            key="unrelated_rule",
        )
        self.assertIsNone(event)

    def test_missing_syscall(self):
        event = make_event(
            [
                'type=PATH msg=audit(1796031399.640:247): '
                'item=0 name="/tmp/test.txt" nametype=CREATE'
            ],
            "1796031399.640:247",
            1796031399.640,
        )
        self.assertIsNone(event)

    def test_failed_operation(self):
        event = self.build_event(
            [("/tmp/lab/file.txt", "NORMAL")],
            success="no",
        )
        self.assertEqual(
            event["payload"]["outcome"], "failure"
        )
        self.assertEqual(event["severity"], "warning")

    def test_empty_path(self):
        event = self.build_event([
            ("(null)", "NORMAL"),
            ("", "CREATE"),
        ])
        self.assertIsNone(event["payload"]["path"])
        self.assertEqual(event["payload"]["paths"], [])

        self.assertEqual(
            event["payload"]["path_records"], []
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
