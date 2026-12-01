import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch


sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1]),
)

import uninstall_linux as uninstaller

from linux_install_units import (
    render_units,
    activation_units,
)


class LinuxUninstallTests(unittest.TestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        self.root = Path(temporary.name)

        self.directory = self.root / "systemd"
        self.directory.mkdir(mode=0o700)

        self.paths = {
            name: self.root / name
            for name in (
                "code", "config", "state"
            )
        }

        for path in self.paths.values():
            path.mkdir(mode=0o700)

        self.cursor = (
            self.paths["state"]
            / "journald.cursor"
        )

        self.cursor.write_text(
            "existing-cursor\n"
        )

        self.token = (
            self.paths["config"]
            / "agent-token.json"
        )

        self.token.write_text(
            "test credentials"
        )

        self.units = render_units(
            "test",
            "system",
            self.paths,
        )

        for name, content in self.units.items():
            (self.directory / name).write_bytes(
                content
            )

        self.original = (
            self.directory
            / "educational-siem-linux02.service"
        )

        self.original.write_text(
            "original service"
        )

        mocks = {
            "systemctl": None,
            "reload_manager": None,
            "unit_info": None,
        }

        for name, result in mocks.items():
            patcher = patch.object(
                uninstaller,
                name,
                return_value=result,
            )

            patcher.start()
            self.addCleanup(patcher.stop)

        uninstaller.unit_info.side_effect = (
            self.unit_info
        )

    def unit_info(self, name):
        path = self.directory / name

        if path.exists():
            return {
                "LoadState": "loaded",
                "FragmentPath": str(path),
                "DropInPaths": "",
            }

        return {
            "LoadState": "not-found",
            "FragmentPath": "",
            "DropInPaths": "",
        }

    def remove(self):
        return uninstaller.unregister_locked(
            self.units,
            self.directory,
        )

    def assert_units_preserved(self):
        for name, content in self.units.items():
            self.assertEqual(
                (self.directory / name).read_bytes(),
                content,
            )

    def test_uninstall_preserves_data(self):
        self.assertTrue(self.remove())

        for name in self.units:
            self.assertFalse(
                (self.directory / name).exists()
            )

        self.assertEqual(
            self.cursor.read_text(),
            "existing-cursor\n",
        )

        self.assertEqual(
            self.token.read_text(),
            "test credentials",
        )

        self.assertEqual(
            self.original.read_text(),
            "original service",
        )

        uninstaller.systemctl.assert_any_call(
            "disable",
            "--now",
            *activation_units(self.units),
        )

    def test_repeated_uninstall(self):
        self.remove()

        uninstaller.systemctl.reset_mock()

        self.assertFalse(self.remove())

        uninstaller.systemctl.assert_not_called()

    def test_partial_installation_rejected(self):
        path = self.directory / next(
            iter(self.units)
        )

        path.unlink()

        with self.assertRaises(RuntimeError):
            self.remove()

        uninstaller.systemctl.assert_not_called()

    def test_modified_unit_rejected(self):
        path = self.directory / next(
            iter(self.units)
        )

        path.write_text("changed unit")

        with self.assertRaises(RuntimeError):
            self.remove()

        self.assertEqual(
            path.read_text(),
            "changed unit",
        )

        uninstaller.systemctl.assert_not_called()

    def test_foreign_unit_rejected(self):
        uninstaller.unit_info.side_effect = None

        uninstaller.unit_info.return_value = {
            "LoadState": "loaded",
            "FragmentPath": "/usr/lib/systemd/system/other.service",
            "DropInPaths": "",
        }

        with self.assertRaises(RuntimeError):
            self.remove()

        self.assert_units_preserved()

        uninstaller.systemctl.assert_not_called()

    def test_dropins_rejected(self):
        def info(name):
            value = self.unit_info(name)

            value["DropInPaths"] = (
                "/etc/systemd/system/override.conf"
            )

            return value

        uninstaller.unit_info.side_effect = info

        with self.assertRaises(RuntimeError):
            self.remove()

        self.assert_units_preserved()

    def test_stop_failure_preserves_units(self):
        uninstaller.systemctl.side_effect = (
            OSError("Stop failed")
        )

        with self.assertRaises(OSError):
            self.remove()

        self.assert_units_preserved()

    def test_reload_failure_restores_units(self):
        uninstaller.reload_manager.side_effect = (
            OSError("Reload failed")
        )

        with self.assertRaises(OSError):
            self.remove()

        self.assert_units_preserved()

        self.assertEqual(
            list(
                self.directory.glob(
                    ".siem-uninstall-*"
                )
            ),
            [],
        )


if __name__ == "__main__":
    unittest.main()
