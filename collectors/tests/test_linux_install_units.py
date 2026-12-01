import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch


sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1]),
)

import linux_install_units as installer


class LinuxInstallUnitsTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.root = Path(directory.name)

        self.paths = {
            name: self.root / name
            for name in (
                "code", "config", "state"
            )
        }

        self.directory = self.root / "systemd"
        self.directory.mkdir(mode=0o700)

        self.units = installer.render_units(
            "test",
            "system",
            self.paths,
        )

        mocks = {
            "unit_info": {
                "LoadState": "not-found",
                "FragmentPath": "",
                "DropInPaths": "",
            },
            "verify_units": None,
            "reload_manager": None,
        }

        for name, result in mocks.items():
            patcher = patch.object(
                installer,
                name,
                return_value=result,
            )

            patcher.start()
            self.addCleanup(patcher.stop)

    def register(self):
        return installer.register_locked(
            self.units,
            self.directory,
        )

    def test_system_profile(self):
        self.assertEqual(len(self.units), 6)

        active = installer.activation_units(
            self.units
        )

        self.assertEqual(len(active), 3)

        self.assertTrue(
            all(name.endswith(".timer")
                for name in active)
        )

        content = self.units[
            "siem-lab-agent-test-auditd.service"
        ]

        self.assertIn(
            b"linux01/auditd_once.py",
            content,
        )

        self.assertIn(
            b"ProtectSystem=strict",
            content,
        )

    def test_docker_profile(self):
        units = installer.render_units(
            "test",
            "docker",
            self.paths,
        )

        self.assertEqual(len(units), 4)

        active = installer.activation_units(units)

        self.assertEqual(len(active), 3)

        capture = units[
            "siem-lab-agent-test-docker-capture.service"
        ]

        delivery = units[
            "siem-lab-agent-test-docker-delivery.service"
        ]

        self.assertIn(
            b"docker_events_agent.py capture",
            capture,
        )

        self.assertIn(
            b"docker_events_agent.py deliver",
            delivery,
        )

        self.assertIn(
            b"Restart=always",
            capture,
        )

    def test_invalid_instance_rejected(self):
        with self.assertRaises(ValueError):
            installer.render_units(
                "../invalid",
                "system",
                self.paths,
            )

    def test_register_units(self):
        self.assertTrue(self.register())

        self.assertEqual(
            len(list(self.directory.iterdir())),
            6,
        )

        for name, content in self.units.items():
            path = self.directory / name

            self.assertEqual(
                path.read_bytes(),
                content,
            )

            self.assertEqual(
                path.stat().st_mode & 0o777,
                0o644,
            )

        installer.reload_manager.assert_called_once()

    def test_repeated_registration(self):
        self.register()

        before = {
            path.name: path.stat().st_ino
            for path in self.directory.iterdir()
        }

        self.assertFalse(self.register())

        after = {
            path.name: path.stat().st_ino
            for path in self.directory.iterdir()
        }

        self.assertEqual(before, after)

    def test_changed_unit_rejected(self):
        self.register()

        path = self.directory / next(
            iter(self.units)
        )

        path.write_text("changed unit")

        with self.assertRaises(RuntimeError):
            self.register()

        self.assertEqual(
            path.read_text(),
            "changed unit",
        )

    def test_partial_registration_rejected(self):
        name = next(iter(self.units))

        (self.directory / name).write_bytes(
            self.units[name]
        )

        with self.assertRaises(RuntimeError):
            self.register()

        self.assertEqual(
            len(list(self.directory.iterdir())),
            1,
        )

    def test_symlink_rejected(self):
        self.register()

        path = self.directory / next(
            iter(self.units)
        )

        path.unlink()
        path.symlink_to(
            self.root / "external"
        )

        with self.assertRaises(RuntimeError):
            self.register()

    def test_unit_conflict_rejected(self):
        installer.unit_info.return_value = {
            "LoadState": "loaded",
            "FragmentPath": "/usr/lib/systemd/system/other.service",
            "DropInPaths": "",
        }

        with self.assertRaises(RuntimeError):
            self.register()

        self.assertFalse(
            list(self.directory.iterdir())
        )

    def test_failed_registration_cleanup(self):
        installer.reload_manager.side_effect = (
            OSError("Reload failed")
        )

        with self.assertRaises(OSError):
            self.register()

        self.assertFalse(
            list(self.directory.iterdir())
        )


if __name__ == "__main__":
    unittest.main()
