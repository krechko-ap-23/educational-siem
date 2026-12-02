import unittest
from pathlib import Path


APP = Path(__file__).resolve().parents[1] / "app"
TEMPLATES = APP / "templates"


class AutoRefreshTests(unittest.TestCase):

    def test_enabled_on_monitoring_pages(self):
        for page in ("overview", "events", "alerts", "sources"):
            template = (
                TEMPLATES / f"{page}.html"
            ).read_text()

            self.assertIn("auto_refresh.html", template)

    def test_disabled_on_investigation_pages(self):
        for page in (
            "incident",
            "incident_report",
            "rules",
            "settings",
            "source_agent",
            "source_token",
            "lab",
        ):
            template = (
                TEMPLATES / f"{page}.html"
            ).read_text()

            self.assertNotIn("auto_refresh.html", template)

    def test_script_asset_exists(self):
        self.assertTrue(
            (APP / "static/js/auto_refresh.js").is_file()
        )
