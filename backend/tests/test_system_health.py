import unittest

from unittest.mock import MagicMock, patch
from urllib.error import URLError

from sqlalchemy.exc import SQLAlchemyError

from app.database import SessionLocal
from app.system_health import (
    read_system_health,
    probe_ollama,
)


class SystemHealthTests(unittest.TestCase):

    def test_database_health(self):
        with SessionLocal() as db:
            result = read_system_health(db)

        self.assertTrue(result["database_online"])
        self.assertTrue(result["database_version"])
        self.assertTrue(result["revision"])
        self.assertTrue(
            1 <= result["monitoring_minutes"] <= 60
        )

    def test_database_failure(self):
        db = MagicMock()

        db.scalar.side_effect = SQLAlchemyError(
            "private database information"
        )

        result = read_system_health(db)

        self.assertFalse(result["database_online"])
        self.assertNotIn(
            "private database information",
            str(result),
        )

        db.rollback.assert_called_once()

    def probe(self, raw):
        opener = MagicMock()

        response = (
            opener.open.return_value
            .__enter__.return_value
        )

        response.read.return_value = raw

        with (
            patch(
                "app.system_health.OLLAMA_URL",
                "http://ollama.test:11434",
            ),
            patch(
                "app.system_health.OLLAMA_MODEL",
                "qwen2.5:3b",
            ),
            patch(
                "app.system_health.build_opener",
                return_value=opener,
            ),
        ):
            return probe_ollama()

    def test_installed_model(self):
        result = self.probe(
            b'{"models":[{"name":"qwen2.5:3b"}]}'
        )

        self.assertEqual(
            result["state"], "installed"
        )

    def test_missing_model(self):
        result = self.probe(b'{"models":[]}')

        self.assertEqual(
            result["state"], "model_missing"
        )

    def test_invalid_response(self):
        result = self.probe(b"not-json")

        self.assertEqual(
            result["state"], "unavailable"
        )

    def test_response_size_limit(self):
        result = self.probe(b"x" * 131073)

        self.assertEqual(
            result["state"], "unavailable"
        )

    def test_offline_ollama(self):
        opener = MagicMock()
        opener.open.side_effect = URLError(
            "Connection refused"
        )

        with patch(
            "app.system_health.build_opener",
            return_value=opener,
        ):
            result = probe_ollama()

        self.assertEqual(
            result["state"], "unavailable"
        )
