import json
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch, Mock


sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1]),
)

import linux_install_state as installer

from linux02.docker_events_queue import DockerEventQueue


class LinuxInstallStateTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.root = Path(directory.name)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)

        self.audit = self.root / "audit.log"
        self.audit.write_bytes(b"existing audit history\n")

    def test_journal_cursors(self):
        installer.initialize_system(
            self.state,
            "test-cursor",
            self.audit,
        )

        for name in (
            "journald.cursor",
            "journald-ssh.cursor",
            "journald-sudo.cursor",
        ):
            path = self.state / name

            self.assertEqual(
                path.read_text(),
                "test-cursor\n",
            )

            self.assertEqual(
                path.stat().st_mode & 0o777,
                0o600,
            )

    def test_audit_initial_position(self):
        installer.initialize_system(
            self.state,
            "test-cursor",
            self.audit,
        )

        saved = json.loads(
            (self.state / "auditd.cursor.json").read_text()
        )

        self.assertEqual(
            saved["inode"],
            self.audit.stat().st_ino,
        )

        self.assertEqual(
            saved["offset"],
            self.audit.stat().st_size,
        )

    def test_empty_cursor_rejected(self):
        with self.assertRaises(ValueError):
            installer.initialize_system(
                self.state,
                "",
                self.audit,
            )

        self.assertEqual(
            list(self.state.iterdir()),
            [],
        )

    def test_existing_cursor_preserved(self):
        cursor = self.state / "journald.cursor"
        cursor.write_text("existing-position\n")

        with self.assertRaises(FileExistsError):
            installer.initialize_system(
                self.state,
                "new-position",
                self.audit,
            )

        self.assertEqual(
            cursor.read_text(),
            "existing-position\n",
        )

    @patch.object(installer.time, "time_ns")
    @patch.object(installer, "nginx_container_id")
    def test_docker_initial_state(self, container, clock):
        container.return_value = "a" * 64
        clock.return_value = 1796128000000000000

        installer.initialize_docker(
            self.state,
            self.root,
            "nginx",
        )

        saved = json.loads(
            (
                self.state
                / "linux02-nginx-cursor.json"
            ).read_text()
        )

        self.assertEqual(
            saved["container_id"],
            "a" * 64,
        )

        self.assertEqual(
            saved["last_ns"],
            clock.return_value,
        )

        self.assertEqual(saved["hashes"], [])

        queue = DockerEventQueue(
            self.state / "queue.sqlite3"
        )

        self.assertEqual(
            queue.cursor(),
            clock.return_value,
        )

    @patch.object(installer.subprocess, "run")
    def test_invalid_container_count(self, run):
        for result in ("", "a" * 64 + "\n" + "b" * 64):
            with self.subTest(result=result):
                run.return_value = Mock(stdout=result)

                with self.assertRaises(RuntimeError):
                    installer.nginx_container_id(
                        self.root,
                        "nginx",
                    )

    def test_required_system_files(self):
        self.assertEqual(
            len(installer.required_state_files("system")),
            4,
        )

    def test_required_docker_files(self):
        self.assertEqual(
            len(installer.required_state_files("docker")),
            2,
        )


if __name__ == "__main__":
    unittest.main()
