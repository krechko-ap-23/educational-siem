import hashlib
import stat
import tempfile
import unittest

from pathlib import Path

from scripts.generate_config import (
    SINCE_VARIABLES,
    build_config,
    hash_password,
    validate_options,
    write_config,
)


PASSWORD = "Example-test-password-2026"


class ConfigGeneratorTests(unittest.TestCase):

    def make_config(self, **changes):
        settings = {
            "instance": "siem-test",
            "bind_ip": "127.0.0.1",
            "port": 9543,
            "host": "siem-test.local",
            "password": PASSWORD,
        }

        settings.update(changes)

        return build_config(**settings)

    def test_instance_isolation(self):
        config = self.make_config()

        self.assertEqual(
            config["COMPOSE_PROJECT_NAME"], "siem-test"
        )

        self.assertEqual(
            config["SIEM_CONTAINER_PREFIX"], "siem-test"
        )

    def test_unique_secrets(self):
        first = self.make_config()
        second = self.make_config()

        for key in (
            "POSTGRES_PASSWORD",
            "SIEM_ADMIN_TOKEN",
            "SIEM_UI_PASSWORD_HASH",
        ):
            self.assertNotEqual(first[key], second[key])

        self.assertEqual(
            len(first["SIEM_ADMIN_TOKEN"]), 64
        )

    def test_password_hash_compatibility(self):
        value = hash_password(PASSWORD)

        salt_hex, digest_hex = value.split(":")
        salt = bytes.fromhex(salt_hex)

        expected = hashlib.scrypt(
            PASSWORD.encode("utf-8"),
            salt=salt,
            n=16384,
            r=8,
            p=1,
            dklen=32,
        )

        self.assertEqual(len(salt), 16)
        self.assertEqual(
            bytes.fromhex(digest_hex), expected
        )

    def test_plaintext_password_excluded(self):
        config = self.make_config()

        self.assertNotIn(
            PASSWORD, "\n".join(config.values())
        )

    def test_short_password_rejected(self):
        with self.assertRaises(ValueError):
            hash_password("short")

    def test_localhost_origin(self):
        config = self.make_config()

        self.assertEqual(
            config["SIEM_UI_ORIGIN"],
            "https://localhost:9543",
        )

    def test_custom_origin(self):
        config = self.make_config(ui_at="host")

        self.assertEqual(
            config["SIEM_UI_ORIGIN"],
            "https://siem-test.local:9543",
        )

    def test_default_https_port(self):
        config = self.make_config(
            port=443,
            ui_at="host",
        )

        self.assertEqual(
            config["SIEM_UI_ORIGIN"],
            "https://siem-test.local",
        )

    def test_correlation_dates(self):
        config = self.make_config()

        for key in SINCE_VARIABLES:
            self.assertEqual(
                config[key], "1970-01-01T00:00:00Z"
            )

    def test_invalid_parameters(self):
        invalid = (
            ("../siem", "127.0.0.1", 9543, "siem.test"),
            ("example", "127.0.0.1", 9543, "siem.test"),
            ("siem-test", "invalid", 9543, "siem.test"),
            ("siem-test", "127.0.0.1", 0, "siem.test"),
            ("siem-test", "127.0.0.1", 65536, "siem.test"),
            ("siem-test", "127.0.0.1", 9543, "localhost"),
            ("siem-test", "127.0.0.1", 9543, "bad\nhost"),
        )

        for settings in invalid:
            with self.subTest(settings=settings):
                with self.assertRaises(ValueError):
                    validate_options(*settings, "localhost")

    def test_private_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env.test"

            write_config(path, self.make_config())

            self.assertEqual(
                stat.S_IMODE(path.stat().st_mode),
                0o600,
            )

    def test_existing_config_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env.test"

            path.write_text("original configuration")

            with self.assertRaises(FileExistsError):
                write_config(path, self.make_config())

            self.assertEqual(
                path.read_text(), "original configuration"
            )

    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "original"

            target.write_text("original configuration")

            path = Path(directory) / ".env.test"
            path.symlink_to(target)

            with self.assertRaises(FileExistsError):
                write_config(path, self.make_config())

            self.assertEqual(
                target.read_text(), "original configuration"
            )


if __name__ == "__main__":
    unittest.main()
