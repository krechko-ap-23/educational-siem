import sys
import tempfile
import unittest

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1]),
)

import linux_install_prepare as installer


class LinuxInstallPrepareTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.root = Path(directory.name)

        self.source = self.root / "source"
        self.source.mkdir()

        self.module = self.source / "collector.py"
        self.module.write_text("print('collector')\n")

        self.token = self.root / "token.json"
        self.token.write_text('{"test": "credential"}')

        self.ca = self.root / "root.crt"
        self.ca.write_text("test certificate")

        self.audit = self.root / "audit.log"
        self.audit.write_text("existing audit event\n")

        self.paths = {
            name: self.root / name / "test-instance"
            for name in ("code", "config", "state")
        }

        self.args = SimpleNamespace(
            instance="test-instance",
            profile="system",
            url="https://siem.example.test:9443/ingest/events",
            token_file=self.token,
            ca=self.ca,
            audit_log=self.audit,
            compose_dir=None,
            compose_service="nginx",
        )

        patcher = patch.object(
            installer,
            "ensure_parent",
            side_effect=lambda path: path.mkdir(
                parents=True,
                exist_ok=True,
                mode=0o700,
            ),
        )

        patcher.start()
        self.addCleanup(patcher.stop)

    def prepare(self):
        return installer.prepare_installation(
            self.args,
            self.paths,
            self.source,
            ["collector.py"],
            lambda: "initial-cursor",
        )

    def test_prepare_installation(self):
        self.assertTrue(self.prepare())

        for path in self.paths.values():
            self.assertTrue(path.is_dir())

            self.assertEqual(
                path.stat().st_mode & 0o777,
                0o700,
            )

        token = (
            self.paths["config"]
            / "agent-token.json"
        )

        self.assertEqual(
            token.read_bytes(),
            self.token.read_bytes(),
        )

        self.assertEqual(
            token.stat().st_mode & 0o777,
            0o600,
        )

        self.assertTrue(
            (
                self.paths["code"]
                / "collectors"
                / "collector.py"
            ).is_file()
        )

    def test_environment_configuration(self):
        self.prepare()

        content = (
            self.paths["config"]
            / "collector.env"
        ).read_text()

        self.assertIn(
            'SIEM_INGEST_URL="' + self.args.url + '"',
            content,
        )

        self.assertIn(
            "SIEM_AGENT_CONFIG=",
            content,
        )

        self.assertNotIn(
            "credential",
            content,
        )

    def test_reinstallation_preserves_cursor(self):
        self.prepare()

        cursor = (
            self.paths["state"]
            / "journald.cursor"
        )

        cursor.write_text("new-saved-position\n")

        self.assertFalse(self.prepare())

        self.assertEqual(
            cursor.read_text(),
            "new-saved-position\n",
        )

    def test_changed_credentials_rejected(self):
        self.prepare()

        installed = (
            self.paths["config"]
            / "agent-token.json"
        )

        original = installed.read_bytes()

        self.token.write_text("different credentials")

        with self.assertRaises(RuntimeError):
            self.prepare()

        self.assertEqual(
            installed.read_bytes(),
            original,
        )

    def test_changed_code_rejected(self):
        self.prepare()

        self.module.write_text("changed source")

        with self.assertRaises(RuntimeError):
            self.prepare()

    def test_partial_installation_rejected(self):
        self.paths["state"].mkdir(
            parents=True,
            mode=0o700,
        )

        with self.assertRaises(RuntimeError):
            self.prepare()

        self.assertFalse(
            self.paths["config"].exists()
        )

    def test_missing_cursor_not_recreated(self):
        self.prepare()

        cursor = (
            self.paths["state"]
            / "journald.cursor"
        )

        cursor.unlink()

        with self.assertRaises(OSError):
            self.prepare()

        self.assertFalse(cursor.exists())

    def test_symlink_rejected(self):
        self.prepare()

        token = (
            self.paths["config"]
            / "agent-token.json"
        )

        token.unlink()
        token.symlink_to(self.token)

        with self.assertRaises(RuntimeError):
            self.prepare()

        self.assertTrue(token.is_symlink())

    def test_failed_preparation_cleanup(self):
        with patch.object(
            installer,
            "initialize_system",
            side_effect=RuntimeError(
                "State initialization failed"
            ),
        ):
            with self.assertRaises(RuntimeError):
                self.prepare()

        for path in self.paths.values():
            self.assertFalse(path.exists())

        self.assertEqual(
            list(self.root.rglob(".siem-stage-*")),
            [],
        )


if __name__ == "__main__":
    unittest.main()
