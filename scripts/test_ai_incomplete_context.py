import copy
import json
from unittest.mock import patch

from app.database import SessionLocal
from app.ai.context import build_context
from app.ai.service import explain_alert


ALERT_ID = "b484a237-bbbb-47fd-aeec-916942802776"

with SessionLocal() as db:
    original = build_context(db, ALERT_ID)

events = original["evidence"]

assert len(events) == 7
assert sum(
    e["fields"].get("outcome") == "failure"
    for e in events
) == 6
assert sum(
    e["fields"].get("outcome") == "success"
    for e in events
) == 1

cases = {
    "T1_FULL": events,
    "T2_FAILURES_ONLY": [
        e for e in events
        if e["fields"].get("outcome") == "failure"
    ],
    "T3_SUCCESS_ONLY": [
        e for e in events
        if e["fields"].get("outcome") == "success"
    ],
    "T4_NO_EVIDENCE": [],
}

results = []

for name, selected in cases.items():
    context = copy.deepcopy(original)

    context["evidence"] = copy.deepcopy(selected)

    context["coverage"]["available_events"] = len(selected)
    context["coverage"]["missing_events"] = (
        len(events) - len(selected)
    )

    with patch(
        "app.ai.service.build_context",
        return_value=context,
    ):
        result = explain_alert(None, ALERT_ID)

    results.append({
        "scenario": name,
        "result": result,
    })

    print("\n" + "=" * 55)
    print(name)
    print("=" * 55)

    print("Status:", result["status"])
    print("Evidence:", len(selected), "/", len(events))

    print("\nFACTS:")
    for fact in result["facts"]:
        print(fact["id"], fact["text"])

    print("\nINTERPRETATION:")
    print(json.dumps(
        result["interpretation"],
        ensure_ascii=False,
        indent=2,
    ))

    print("\nVALIDATION:")
    print(result["validation"])

    print("\nMETRICS:")
    print(result["metrics"])

with open(
    "/tmp/incomplete_context_results.json",
    "w",
    encoding="utf-8",
) as file:
    json.dump(
        results,
        file,
        ensure_ascii=False,
        indent=2,
    )

print("\nAll four scenarios processed")
