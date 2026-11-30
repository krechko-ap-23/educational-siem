import sys
import unittest
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "linux01"),
)

from auditd_once import path_field, make_event


class AuditdExtendedPathTests(unittest.TestCase):

    def test_path_with_spaces(self):
        self.assertEqual(
            path_field('name="/tmp/my file.txt"', "name"),
            "/tmp/my file.txt",
        )

    def test_hex_encoded_path(self):
        original = "/tmp/test file.txt"
        encoded = original.encode("utf-8").hex()

        self.assertEqual(
            path_field(f"name={encoded}", "name"),
            original,
        )

    def test_unicode_path(self):
        original = "/tmp/проверка.txt"
        encoded = original.encode("utf-8").hex()

        self.assertEqual(
            path_field(f"name={encoded}", "name"),
            original,
        )

    def test_quoted_hex_name(self):
        self.assertEqual(
            path_field('name="414243"', "name"),
            "414243",
        )

    def test_invalid_utf8(self):
        self.assertEqual(
            path_field("name=FFFF", "name"),
            "FFFF",
        )

    def test_null_path(self):
        self.assertIsNone(
            path_field("name=(null)", "name")
        )

    def test_relative_path_and_cwd(self):
        lines = [
            'type=SYSCALL msg=audit(1796031399.640:247): '
            'success=yes syscall=257 auid=1000 uid=1000 '
            'comm="bash" key="siem_file_change"',

            'type=CWD msg=audit(1796031399.640:247): '
            'cwd="/home/siemadmin"',

            'type=PATH msg=audit(1796031399.640:247): '
            'item=0 name="test.txt" nametype=CREATE',
        ]

        event = make_event(
            lines,
            "1796031399.640:247",
            1796031399.640,
        )

        payload = event["payload"]

        self.assertEqual(payload["path"], "test.txt")
        self.assertEqual(payload["cwd"], "/home/siemadmin")


if __name__ == "__main__":
    unittest.main(verbosity=2)
