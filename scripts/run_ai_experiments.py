import csv
import json
import os
import time
from pathlib import Path
from datetime import datetime, timezone

from app.database import SessionLocal
from app.ai.context import build_context
from app.ai.facts import extract_facts
from app.ai.client import generate
from app.ai.config import OLLAMA_MODEL
from app.ai.prompts import (
    SYSTEM_PROMPT,
    RESPONSE_SCHEMA,
    build_prompt,
)
from app.ai.validator import validate_response
from app.ai.quality import assess_quality


SCENARIOS = {
    "S1_SSH_SEQUENCE":
        "b484a237-bbbb-47fd-aeec-916942802776",
    "S2_WINDOWS_ADMIN":
        "8e3b741d-f632-477e-a23b-f92cf34b5752",
    "S3_POWERSHELL":
        "33e64b0b-0824-4f9d-858b-59ec3c65f66d",
    "S4_LINUX_SSH":
        "ba3bbe3b-ad1f-4683-999f-b20e4b6ad25b",
    "S5_NGINX_404":
        "effcc3d7-cf70-4aaf-afc2-e72a4d65fbf8",
}

BASE_SYSTEM = """
Ты аналитик информационной безопасности.
Объясни инцидент на русском языке.
Раздели ответ на факты, гипотезы,
рекомендации и ограничения анализа.
Не утверждай компрометацию без доказательств.
"""

OUTPUT = Path(
    os.getenv("EXPERIMENT_DIR", "/tmp/ai-experiments")
)

OUTPUT.mkdir(parents=True, exist_ok=True)

RESULTS_FILE = OUTPUT / "results.json"
METRICS_FILE = OUTPUT / "metrics.csv"

results = []


def save_results():
    RESULTS_FILE.write_text(
        json.dumps(
            results,
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    columns = [
        "scenario",
        "method",
        "model",
        "status",
        "json_valid",
        "validation_valid",
        "quality_warnings",
        "total_seconds",
        "generation_seconds",
        "load_seconds",
        "prompt_tokens",
        "generated_tokens",
        "evidence_count",
        "facts_count",
        "wall_seconds",
    ]

    with METRICS_FILE.open(
        "w", encoding="utf-8-sig", newline=""
    ) as file:
        writer = csv.DictWriter(
            file, fieldnames=columns
        )
        writer.writeheader()

        for item in results:
            writer.writerow({
                key: item.get(key)
                for key in columns
            })


def run_experiment(name, context, facts, method):
    alert = context["alert"]

    summary = {
        "rule": alert["rule_title"],
        "server": alert["server"],
        "severity": alert["severity"],
        "event_count": alert["event_count"],
    }

    if method == "A":
        system = BASE_SYSTEM
        prompt = json.dumps(
            summary, ensure_ascii=False
        )
        response_format = None

    elif method == "B":
        system = BASE_SYSTEM
        prompt = json.dumps({
            "alert": summary,
            "evidence": context["evidence"],
        }, ensure_ascii=False)

        prompt += (
            "\nВерни JSON с фактами, гипотезами, "
            "рекомендациями и ограничениями. "
            "Ссылайся на идентификаторы событий."
        )

        response_format = "json"

    elif method == "C":
        system = SYSTEM_PROMPT
        prompt = build_prompt(context, facts)
        response_format = RESPONSE_SCHEMA

    else:
        raise ValueError("Unknown method")

    started = time.monotonic()

    item = {
        "scenario": name,
        "method": method,
        "model": OLLAMA_MODEL,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "status": "pending",
        "alert": alert,
        "evidence": context["evidence"],
        "facts": facts,
        "coverage": context["coverage"],
        "system_prompt": system,
        "input_prompt": prompt,
        "evidence_count": len(context["evidence"]),
        "facts_count": len(facts),
        "json_valid": None,
        "validation_valid": None,
        "quality_warnings": None,
    }

    try:
        generated = generate(
            system=system,
            prompt=prompt,
            response_format=response_format,
        )

        raw = generated["response"]

        item["response"] = raw
        item["finish_reason"] = generated["finish_reason"]
        item.update(generated["metrics"])

        try:
            json.loads(raw)
            item["json_valid"] = True
        except json.JSONDecodeError:
            item["json_valid"] = False

        item["status"] = (
            "completed"
            if generated["finish_reason"] == "stop"
            else "incomplete"
        )

        if method == "C":
            validation = validate_response(raw, facts)

            if generated["finish_reason"] != "stop":
                validation["valid"] = False
                validation["data"] = None
                validation["errors"].append(
                    "Generation did not finish normally"
                )

            item["validation"] = validation
            item["validation_valid"] = validation["valid"]

            if validation["valid"]:
                quality = assess_quality(
                    validation["data"],
                    facts,
                    alert,
                )

                item["quality"] = quality
                item["quality_warnings"] = (
                    quality["warning_count"]
                )
            else:
                item["status"] = "rejected"

    except Exception as error:
        item["status"] = "error"
        item["error_type"] = type(error).__name__

    item["wall_seconds"] = round(
        time.monotonic() - started, 3
    )

    return item


for name, alert_id in SCENARIOS.items():
    with SessionLocal() as db:
        context = build_context(db, alert_id)

    facts = extract_facts(context)

    for method in ("A", "B", "C"):
        print(
            f"Running {name} | {method} | "
            f"{OLLAMA_MODEL}",
            flush=True,
        )

        result = run_experiment(
            name, context, facts, method
        )

        results.append(result)
        save_results()

        print(
            f"Status: {result['status']} | "
            f"Time: {result['wall_seconds']} s",
            flush=True,
        )

print(f"Completed experiments: {len(results)}")
print(f"Results: {RESULTS_FILE}")
print(f"Metrics: {METRICS_FILE}")
