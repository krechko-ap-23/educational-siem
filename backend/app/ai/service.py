from app.ai.quality import assess_quality
from app.ai.context import build_context
from app.ai.facts import extract_facts
from app.ai.client import generate, OllamaError
from app.ai.prompts import (
    SYSTEM_PROMPT,
    RESPONSE_SCHEMA,
    build_prompt,
)
from app.ai.validator import validate_response


def explain_alert(db, alert_id):
    context = build_context(db, alert_id)
    facts = extract_facts(context)

    result = {
        "alert": context["alert"],
        "coverage": context["coverage"],
        "evidence": context["evidence"],
        "facts": facts,
        "interpretation": None,
        "validation": None,
        "quality": None,
        "model": None,
        "metrics": None,
        "status": "pending",
    }

    if not context["evidence"]:
        result["status"] = "insufficient_evidence"
        return result

    prompt = build_prompt(context, facts)

    try:
        generated = generate(
            system=SYSTEM_PROMPT,
            prompt=prompt,
            response_format=RESPONSE_SCHEMA,
        )
    except OllamaError:
        result["status"] = "model_unavailable"
        return result

    validation = validate_response(
        generated["response"],
        facts,
    )

    if generated["finish_reason"] != "stop":
        validation["valid"] = False
        validation["data"] = None
        validation["errors"].append(
            "Generation did not finish normally"
        )

    result["model"] = generated["model"]
    result["metrics"] = generated["metrics"]

    result["validation"] = {
        "valid": validation["valid"],
        "errors": validation["errors"],
    }

    if validation["valid"]:
        result["interpretation"] = validation["data"]
        result["quality"] = assess_quality(
            validation["data"],
            facts,
            context["alert"],
        )
        result["status"] = "completed"
    else:
        result["status"] = "rejected"

    return result
