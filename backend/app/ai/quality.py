import re
import unicodedata


def normalize_text(value):
    value = unicodedata.normalize(
        "NFKC", str(value)
    ).casefold()

    value = re.sub(r"[^\w\s]", " ", value)

    return " ".join(value.split())


def assess_quality(interpretation, facts, alert):
    warnings = []

    if not interpretation:
        return {
            "warnings": warnings,
            "warning_count": 0,
        }

    fact_texts = {
        normalize_text(fact["text"]): fact["id"]
        for fact in facts
    }

    rule_title = normalize_text(
        alert.get("rule_title", "")
    )

    seen = set()

    for index, hypothesis in enumerate(
        interpretation["hypotheses"], start=1
    ):
        text = normalize_text(hypothesis["text"])

        if text in seen:
            warnings.append({
                "code": "duplicate_hypothesis",
                "item": index,
                "message": "Повторяющаяся гипотеза",
            })

        seen.add(text)

        if text in fact_texts:
            warnings.append({
                "code": "fact_repetition",
                "item": index,
                "fact": fact_texts[text],
                "message": (
                    "Гипотеза повторяет исходный факт"
                ),
            })

        if rule_title and text == rule_title:
            warnings.append({
                "code": "rule_repetition",
                "item": index,
                "message": (
                    "Гипотеза повторяет название правила"
                ),
            })

    seen = set()

    for index, recommendation in enumerate(
        interpretation["recommendations"], start=1
    ):
        text = normalize_text(recommendation)

        if text in seen:
            warnings.append({
                "code": "duplicate_recommendation",
                "item": index,
                "message": (
                    "Повторяющаяся рекомендация"
                ),
            })

        seen.add(text)

    return {
        "warnings": warnings,
        "warning_count": len(warnings),
    }
