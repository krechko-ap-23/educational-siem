import os
import unittest

from pathlib import Path
from unittest.mock import patch

from collectors.collector_config import (
    NoRedirect,
    agent_config_path,
    ca_path,
    configured_path,
    ingest_url,
    state_dir,
    validate_ingest_url,
)


class CollectorConfigTests(unittest.TestCase):

    def test_default_path(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(
                state_dir("/var/lib/siem"),
                Path("/var/lib/siem"),
            )

    def test_state_override(self):
        with patch.dict(
            os.environ,
            {"SIEM_STATE_DIR": "/tmp/siem-state"},
        ):
            self.assertEqual(
                state_dir("/var/lib/siem"),
                Path("/tmp/siem-state"),
            )

    def test_agent_config_override(self):
        with patch.dict(
            os.environ,
            {"SIEM_AGENT_CONFIG": "/etc/siem/agent.json"},
        ):
            self.assertEqual(
                agent_config_path("/default/agent.json"),
                Path("/etc/siem/agent.json"),
            )

    def test_ca_override(self):
        with patch.dict(
            os.environ,
            {"SIEM_CA_FILE": "/etc/siem/root.crt"},
        ):
            self.assertEqual(
                ca_path("/default/root.crt"),
                Path("/etc/siem/root.crt"),
            )

    def test_invalid_path(self):
        for value in ("", "relative/path"):
            with self.subTest(value=value), patch.dict(
                os.environ, {"TEST_PATH": value}
            ):
                with self.assertRaises(ValueError):
                    configured_path("TEST_PATH", "/default")

    def test_default_url(self):
        url = "https://localhost:9443/ingest/events"

        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(ingest_url(url), url)

    def test_url_override(self):
        custom = "https://example.test:9543/ingest/events"

        with patch.dict(
            os.environ,
            {"SIEM_INGEST_URL": custom},
        ):
            self.assertEqual(
                ingest_url(
                    "https://localhost:9443/ingest/events"
                ),
                custom,
            )

    def test_invalid_urls(self):
        for url in (
            "http://localhost/ingest/events",
            "https://localhost/invalid",
            "https://user:pass@localhost/ingest/events",
            "https://localhost/ingest/events?x=1",
            "https://localhost/ingest/events#fragment",
            "https://localhost:99999/ingest/events",
            "https://localhost:0/ingest/events",
            "https://localhost/ingest/events\n",
            "https:///ingest/events",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    validate_ingest_url(url)

    def test_ipv6_url(self):
        url = "https://[::1]:9443/ingest/events"

        self.assertEqual(validate_ingest_url(url), url)

    def test_redirect_disabled(self):
        result = NoRedirect().redirect_request(
            None, None, 302, "", {}, "https://other.test"
        )

        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
