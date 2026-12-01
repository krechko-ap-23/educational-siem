import subprocess
import unittest

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


class InstallerCLITests(unittest.TestCase):

    def check_rejected(self, script, arguments, expected):
        result = subprocess.run(
            ["bash", str(ROOT / "scripts" / script), *arguments],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=10,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            expected,
            result.stdout + result.stderr,
        )

    def test_reserved_names(self):
        for name in ("siem", "educational-siem", "example"):
            with self.subTest(name=name):
                self.check_rejected(
                    "install.sh",
                    ["--instance", name, "--check"],
                    "Reserved instance name",
                )

    def test_invalid_instance_name(self):
        self.check_rejected(
            "install.sh",
            ["--instance", "../invalid", "--check"],
            "Invalid instance name",
        )

    def test_missing_instance(self):
        self.check_rejected(
            "install.sh",
            [],
            "Usage:",
        )

    def test_unknown_install_mode(self):
        self.check_rejected(
            "install.sh",
            ["--instance", "test-instance", "--invalid"],
            "Usage:",
        )

    def test_unknown_management_action(self):
        self.check_rejected(
            "siemctl.sh",
            ["--instance", "test-instance", "invalid"],
            "Usage:",
        )

    def test_unknown_service(self):
        self.check_rejected(
            "siemctl.sh",
            ["--instance", "test-instance", "logs", "invalid"],
            "Unknown service",
        )

    def test_unexpected_argument(self):
        self.check_rejected(
            "siemctl.sh",
            ["--instance", "test-instance", "start", "api"],
            "Usage:",
        )

    def test_invalid_backup_action(self):
        self.check_rejected(
            "instance_backup.sh",
            ["--instance", "test-instance", "invalid", "/tmp"],
            "Unsupported action",
        )

    def test_missing_backup_path(self):
        self.check_rejected(
            "instance_backup.sh",
            ["--instance", "test-instance", "backup-db"],
            "Usage:",
        )


if __name__ == "__main__":
    unittest.main()
