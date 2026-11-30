import unittest

from app.ai.quality import assess_quality


FACTS = [
    {
        "id": "F1",
        "text": "Неуспешных аутентификаций: 6.",
    }
]

ALERT = {
    "rule_title": "Успешный SSH-вход после серии отказов"
}


def check(hypotheses, recommendations=None):
    return assess_quality(
        {
            "hypotheses": [
                {"text": text}
                for text in hypotheses
            ],
            "recommendations": (
                recommendations or ["Проверить журналы"]
            ),
        },
        FACTS,
        ALERT,
    )


class QualityTests(unittest.TestCase):

    def test_valid_hypothesis(self):
        result = check(["Возможен подбор пароля"])
        self.assertEqual(result["warning_count"], 0)

    def test_duplicate_hypothesis(self):
        result = check([
            "Возможен подбор пароля",
            "Возможен подбор пароля.",
        ])
        self.assertEqual(
            result["warnings"][0]["code"],
            "duplicate_hypothesis",
        )

    def test_fact_repetition(self):
        result = check([
            "Неуспешных аутентификаций: 6"
        ])
        self.assertEqual(
            result["warnings"][0]["code"],
            "fact_repetition",
        )

    def test_rule_repetition(self):
        result = check([
            ALERT["rule_title"]
        ])
        self.assertEqual(
            result["warnings"][0]["code"],
            "rule_repetition",
        )

    def test_duplicate_recommendation(self):
        result = check(
            ["Возможен подбор пароля"],
            ["Проверить журналы", "Проверить журналы."],
        )
        self.assertEqual(
            result["warnings"][0]["code"],
            "duplicate_recommendation",
        )

    def test_empty_interpretation(self):
        result = assess_quality(None, FACTS, ALERT)
        self.assertEqual(result["warning_count"], 0)

    def test_case_normalization(self):
        result = check([
            "ВОЗМОЖЕН ПОДБОР ПАРОЛЯ",
            "Возможен подбор пароля.",
        ])
        self.assertEqual(result["warning_count"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
