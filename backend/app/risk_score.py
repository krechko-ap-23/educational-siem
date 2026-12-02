from dataclasses import dataclass

from sqlalchemy import case

from app.rule_catalog import ALL_RULES


SEVERITY_POINTS = {
    "low": 20,
    "medium": 40,
    "high": 65,
    "critical": 80,
}

METHOD_POINTS = {
    "signature": 0,
    "threshold": 3,
    "sequence": 5,
}

RULES = {rule.id: rule for rule in ALL_RULES}


@dataclass(frozen=True)
class RiskScore:
    score: int
    level: str
    label: str
    severity_points: int
    evidence_points: int
    method_points: int
    known: bool
    synthetic: bool


def risk_level(score):
    if score >= 80:
        return "critical", "Критический"
    if score >= 60:
        return "high", "Высокий"
    if score >= 30:
        return "medium", "Средний"
    return "low", "Низкий"


def calculate_risk(rule_id, event_count, synthetic=False):
    rule = RULES.get(rule_id)

    if rule is None:
        return RiskScore(
            0, "unknown", "Не оценён",
            0, 0, 0, False, synthetic,
        )

    base = SEVERITY_POINTS[rule.severity]
    evidence = min(15, max(0, event_count - 1))
    method = METHOD_POINTS[rule.method]

    score = base + evidence + method
    level, label = risk_level(score)

    return RiskScore(
        score, level, label,
        base, evidence, method,
        True, synthetic,
    )


def alert_risk(alert):
    return calculate_risk(
        alert.rule_id,
        alert.event_count,
        alert.synthetic,
    )


def risk_score_expression(rule_id, event_count):
    points = {
        rule.id: (
            SEVERITY_POINTS[rule.severity]
            + METHOD_POINTS[rule.method]
        )
        for rule in ALL_RULES
    }

    base = case(points, value=rule_id, else_=0)

    evidence = case(
        (event_count <= 1, 0),
        (event_count >= 16, 15),
        else_=event_count - 1,
    )

    return case(
        (rule_id.in_(list(points)), base + evidence),
        else_=0,
    )
