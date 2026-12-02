import unittest

from sqlalchemy import text

from app.database import SessionLocal
from app.lab_runner import SCENARIOS, run_scenario


class LabMethodsTests(unittest.TestCase):

    def check_scenario(self, scenario_id, expected, evidence_count):
        with SessionLocal() as db:
            db.execute(text("SET TRANSACTION READ ONLY"))
            result = run_scenario(db, scenario_id)

            self.assertTrue(result["passed"])
            self.assertEqual(result["actual_windows"], expected)
            self.assertEqual(
                result["rule_id"],
                SCENARIOS[scenario_id].rule_id,
            )

            if expected:
                evidence = result["windows"][0]["evidence_ids"]

                self.assertEqual(len(evidence), evidence_count)
                self.assertEqual(
                    evidence,
                    [event["id"] for event in result["events"]],
                )

    def test_windows_signature_positive(self):
        self.check_scenario("windows_user_created", 1, 1)

    def test_windows_signature_negative(self):
        self.check_scenario("windows_normal_login", 0, 0)

    def test_nginx_threshold_positive(self):
        self.check_scenario("nginx_exact_threshold", 1, 5)

    def test_nginx_threshold_negative(self):
        self.check_scenario("nginx_mixed_statuses", 0, 0)

    def test_ssh_sequence_positive(self):
        self.check_scenario("ssh_sequence_detected", 1, 6)

    def test_ssh_sequence_negative(self):
        self.check_scenario("ssh_sequence_expired", 0, 0)
