import json
import unittest

from app.ai.validator import validate_response


FACTS = [
    {
        "id": "F1",
        "text": "Шесть неуспешных входов",
        "evidence": ["E1", "E2"],
    },
    {
        "id": "F2",
        "text": "Один успешный вход",
        "evidence": ["E3"],
    },
]


def valid_response():
    return {
        "hypotheses": [
            {
                "text": "Возможен подбор пароля.",
                "fact_refs": ["F1", "F2"],
            }
        ],
        "recommendations": [
            "Проверить историю аутентификации."
        ],
        "limitations": [
            "Намерения пользователя неизвестны."
        ],
    }


class ValidatorTests(unittest.TestCase):

    def validate(self, data):
        return validate_response(
            json.dumps(data),
            FACTS,
        )

    def test_valid_response(self):
        self.assertTrue(
            self.validate(valid_response())["valid"]
        )

    def test_invalid_json(self):
        self.assertFalse(
            validate_response(
                "not json", FACTS
            )["valid"]
        )

    def test_unknown_fact_reference(self):
        data = valid_response()
        data["hypotheses"][0]["fact_refs"] = ["F999"]
        self.assertFalse(self.validate(data)["valid"])

    def test_missing_references(self):
        data = valid_response()
        data["hypotheses"][0]["fact_refs"] = []
        self.assertFalse(self.validate(data)["valid"])

    def test_missing_required_field(self):
        data = valid_response()
        del data["limitations"]
        self.assertFalse(self.validate(data)["valid"])

    def test_unexpected_field(self):
        data = valid_response()
        data["verified_facts"] = ["Attack confirmed"]
        self.assertFalse(self.validate(data)["valid"])

    def test_wrong_data_type(self):
        data = valid_response()
        data["recommendations"] = "text"
        self.assertFalse(self.validate(data)["valid"])

    def test_empty_hypothesis(self):
        data = valid_response()
        data["hypotheses"][0]["text"] = ""
        self.assertFalse(self.validate(data)["valid"])

    def test_oversized_text(self):
        data = valid_response()
        data["hypotheses"][0]["text"] = "a" * 1001
        self.assertFalse(self.validate(data)["valid"])

    def test_empty_hypotheses(self):
        data = valid_response()
        data["hypotheses"] = []
        self.assertFalse(self.validate(data)["valid"])

    def test_invalid_reference_type(self):
        data = valid_response()
        data["hypotheses"][0]["fact_refs"] = [123]
        self.assertFalse(self.validate(data)["valid"])

    def test_too_many_hypotheses(self):
        data = valid_response()
        data["hypotheses"] *= 4
        self.assertFalse(self.validate(data)["valid"])

    def test_non_object_json(self):
        self.assertFalse(self.validate([])["valid"])

    def test_semantic_validation_limitation(self):
        data = valid_response()
        data["hypotheses"][0]["text"] = (
            "Компрометация сервера доказана."
        )

        # Structural validation cannot determine
        # semantic truth.
        self.assertTrue(self.validate(data)["valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
