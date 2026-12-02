import unittest

from sqlalchemy import create_engine, literal, select

from app.risk_score import (
    RULES,
    calculate_risk,
    risk_level,
    risk_score_expression,
)


class RiskScoreTests(unittest.TestCase):

    def test_signature(self):
        risk = calculate_risk(
            "windows_user_created_v1", 1
        )
        self.assertEqual(risk.score, 40)

    def test_threshold(self):
        risk = calculate_risk(
            "ssh_failed_login_v1", 5, True
        )
        self.assertEqual(risk.score, 47)
        self.assertTrue(risk.synthetic)

    def test_sequence(self):
        risk = calculate_risk(
            "ssh_failed_then_success_v1", 6
        )
        self.assertEqual(risk.score, 75)

    def test_evidence_limit(self):
        risk = calculate_risk(
            "ssh_failed_login_v1", 100000
        )
        self.assertEqual(risk.evidence_points, 15)
        self.assertEqual(risk.score, 58)

    def test_unknown_rule(self):
        risk = calculate_risk("unknown_rule", 100)
        self.assertFalse(risk.known)
        self.assertEqual(risk.score, 0)
        self.assertEqual(risk.level, "unknown")

    def test_level_boundaries(self):
        expected = {
            0: "low",
            29: "low",
            30: "medium",
            59: "medium",
            60: "high",
            79: "high",
            80: "critical",
            100: "critical",
        }
        for score, level in expected.items():
            self.assertEqual(risk_level(score)[0], level)

    def test_all_rules(self):
        for rule_id in RULES:
            for count in (1, 5, 16, 1000):
                with self.subTest(rule=rule_id, count=count):
                    risk = calculate_risk(rule_id, count)
                    self.assertTrue(risk.known)
                    self.assertIn(risk.score, range(101))

    def test_sql_matches_python(self):
        engine = create_engine("sqlite://")
        try:
            with engine.connect() as conn:
                for rule_id in [*RULES, "unknown"]:
                    for count in (1, 5, 16, 1000):
                        score = conn.scalar(select(
                            risk_score_expression(
                                literal(rule_id),
                                literal(count),
                            )
                        ))
                        self.assertEqual(
                            score,
                            calculate_risk(rule_id, count).score,
                        )
        finally:
            engine.dispose()
