import unittest

from app.lab_runner import SCENARIOS, run_scenario
from app.rule_catalog import RULES_BY_ID
from app.database import SessionLocal


class LabCoverageTests(unittest.TestCase):

    def test_all_rules_have_scenarios(self):
        covered = {
            scenario.rule_id
            for scenario in SCENARIOS.values()
        }

        self.assertEqual(
            covered,
            set(RULES_BY_ID),
        )

    def test_positive_and_negative_coverage(self):
        for rule_id in RULES_BY_ID:
            with self.subTest(rule=rule_id):
                expected = {
                    scenario.expected_windows
                    for scenario in SCENARIOS.values()
                    if scenario.rule_id == rule_id
                }

                self.assertIn(0, expected)
                self.assertIn(1, expected)

    def test_all_scenarios(self):
        with SessionLocal() as db:
            for scenario_id in SCENARIOS:
                with self.subTest(scenario=scenario_id):
                    result = run_scenario(db, scenario_id)

                    self.assertTrue(
                        result["passed"],
                        result,
                    )


if __name__ == "__main__":
    unittest.main()
