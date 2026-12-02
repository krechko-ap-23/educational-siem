import unittest

from sqlalchemy import text

from app.database import SessionLocal
from app.lab_runner import SCENARIOS, run_scenario


class LabRunnerTests(unittest.TestCase):
    def run_case(self, scenario_id):
        with SessionLocal() as db:
            return run_scenario(db, scenario_id)

    def test_below_threshold(self):
        result = self.run_case("ssh_below_threshold")
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(result["actual_windows"], 0)
        self.assertTrue(result["passed"])

    def test_exact_threshold(self):
        result = self.run_case("ssh_exact_threshold")
        self.assertEqual(result["actual_windows"], 1)
        self.assertTrue(result["passed"])

        window = result["windows"][0]
        self.assertEqual(window["event_count"], 5)
        self.assertEqual(
            set(window["evidence_ids"]),
            {event["id"] for event in result["events"]},
        )

    def test_outside_window(self):
        result = self.run_case("ssh_outside_window")
        self.assertEqual(result["actual_windows"], 0)
        self.assertTrue(result["passed"])

    def test_split_ips(self):
        result = self.run_case("ssh_split_ips")
        self.assertEqual(result["actual_windows"], 0)
        self.assertTrue(result["passed"])

    def test_unknown_scenario(self):
        with SessionLocal() as db:
            with self.assertRaises(KeyError):
                run_scenario(db, "unknown")

    def test_scenarios_execute_read_only(self):
        with SessionLocal() as db:
            db.execute(text("SET TRANSACTION READ ONLY"))

            for scenario_id in SCENARIOS:
                with self.subTest(scenario=scenario_id):
                    result = run_scenario(db, scenario_id)
                    self.assertTrue(result["passed"])
