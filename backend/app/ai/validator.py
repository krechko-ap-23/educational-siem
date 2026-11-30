import json


MAX_RESPONSE_LENGTH = 20000
MAX_TEXT_LENGTH = 1000


def validate_response(raw_response, facts):
    errors = []

    result = {
        "valid": False,
        "errors": errors,
        "data": None,
    }

    if not isinstance(raw_response, str):
        errors.append("Response must be a string")
        return result

    if len(raw_response) > MAX_RESPONSE_LENGTH:
        errors.append("Response is too large")
        return result

    try:
        data = json.loads(raw_response)
    except json.JSONDecodeError:
        errors.append("Invalid JSON")
        return result

    if not isinstance(data, dict):
        errors.append("Expected JSON object")
        return result

    required = {
        "hypotheses",
        "recommendations",
        "limitations",
    }

    missing = required - set(data)
    unexpected = set(data) - required

    if missing:
        errors.append(
            f"Missing fields: {sorted(missing)}"
        )

    if unexpected:
        errors.append(
            f"Unexpected fields: {sorted(unexpected)}"
        )

    known_facts = {
        fact["id"] for fact in facts
    }

    def valid_text(value):
        return (
            isinstance(value, str)
            and bool(value.strip())
            and len(value) <= MAX_TEXT_LENGTH
        )

    hypotheses = data.get("hypotheses")

    if (
        not isinstance(hypotheses, list)
        or not 1 <= len(hypotheses) <= 3
    ):
        errors.append("Invalid hypotheses list")

    else:
        for index, item in enumerate(hypotheses):
            label = f"hypotheses[{index}]"

            if not isinstance(item, dict):
                errors.append(f"{label}: invalid object")
                continue

            if set(item) != {"text", "fact_refs"}:
                errors.append(f"{label}: invalid fields")

            if not valid_text(item.get("text")):
                errors.append(f"{label}: invalid text")

            refs = item.get("fact_refs")

            if not isinstance(refs, list) or not refs:
                errors.append(f"{label}: missing references")
                continue

            for ref in refs:
                if (
                    not isinstance(ref, str)
                    or ref not in known_facts
                ):
                    errors.append(
                        f"{label}: unknown fact reference"
                    )

    for key, limit in (
        ("recommendations", 5),
        ("limitations", 4),
    ):
        items = data.get(key)

        if (
            not isinstance(items, list)
            or not 1 <= len(items) <= limit
        ):
            errors.append(f"Invalid {key} list")
            continue

        for index, value in enumerate(items):
            if not valid_text(value):
                errors.append(
                    f"{key}[{index}]: invalid text"
                )

    result["valid"] = not errors

    if result["valid"]:
        result["data"] = data

    return result
