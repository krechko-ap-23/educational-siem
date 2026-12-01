import json
import os
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from collectors.collector_config import read_agent_credentials


class CollectorCredentialsTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.root = Path(directory.name)
        self.legacy = self.root / "agent-token"
        self.config = self.root / "agent-token.json"

        self.token = "siem_agent_" + "A" * 43
        self.agent_id = str(uuid4())

        self.legacy.write_text(self.token + "\n")
        self.config.write_text(json.dumps({
            "token": self.token,
            "agent_id": self.agent_id,
        }))

    def test_json_config(self):
        self.assertEqual(
            read_agent_credentials(self.legacy, self.config),
            (self.token, self.agent_id),
        )

    def test_environment_config(self):
        with patch.dict(os.environ, {
            "SIEM_AGENT_CONFIG": str(self.config)
        }):
            self.assertEqual(
                read_agent_credentials(self.legacy),
                (self.token, self.agent_id),
            )

    def test_legacy_token(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(
                read_agent_credentials(self.legacy),
                (self.token, None),
            )

    def test_invalid_token(self):
        self.config.write_text(json.dumps({
            "token": "invalid",
            "agent_id": self.agent_id,
        }))

        with self.assertRaises(ValueError):
            read_agent_credentials(self.legacy, self.config)

    def test_invalid_agent_id(self):
        self.config.write_text(json.dumps({
            "token": self.token,
            "agent_id": "invalid",
        }))

        with self.assertRaises(ValueError):
            read_agent_credentials(self.legacy, self.config)

    def test_missing_config_no_fallback(self):
        self.config.unlink()

        with patch.dict(os.environ, {
            "SIEM_AGENT_CONFIG": str(self.config)
        }):
            with self.assertRaises(ValueError):
                read_agent_credentials(self.legacy)


if __name__ == "__main__":
    unittest.main()
