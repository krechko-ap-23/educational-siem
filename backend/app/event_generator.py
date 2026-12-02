#!/usr/bin/env python3

import argparse
import getpass
import http.client
import json
import re
import ssl
import time

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import IPv4Address
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID, uuid4, uuid5


GENERATOR = "kali-training"

CATEGORIES = (
    "Linux / SSH",
    "Linux / Sudo",
    "Linux / Auditd",
    "Windows Security / System",
    "PowerShell",
    "Nginx",
    "Docker",
)


def category(scenario):
    rule = scenario["rule_id"]

    if rule.startswith("ssh_"):
        return CATEGORIES[0]

    if rule.startswith("linux_sudo_"):
        return CATEGORIES[1]

    if scenario["events"][0]["source"] == "linux.auditd":
        return CATEGORIES[2]

    if rule.startswith("powershell_"):
        return CATEGORIES[4]

    if rule.startswith("windows_"):
        return CATEGORIES[3]

    if rule.startswith("nginx_"):
        return CATEGORIES[5]

    if rule.startswith("docker_"):
        return CATEGORIES[6]

    raise ValueError(f"Unknown category: {rule}")


def build_batch(scenario):
    run_id = uuid4()
    items = scenario["events"]

    if not re.fullmatch(
        r"[a-z0-9_]{1,100}", scenario["id"]
    ):
        raise ValueError("Invalid scenario identifier")

    if not 1 <= len(items) <= 100:
        raise ValueError("Invalid event count")

    offsets = [
        item["offset_seconds"]
        for item in items
    ]

    if any(
        type(offset) is not int
        or not 0 <= offset <= 3600
        for offset in offsets
    ):
        raise ValueError("Invalid time offsets")

    base = datetime.now(timezone.utc) - timedelta(
        seconds=max(offsets) + 1
    )

    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)

    addresses = {}
    records = {}
    prepared = []

    def mapped_ip(value):
        try:
            IPv4Address(value)
        except (ValueError, TypeError):
            return value

        if value not in addresses:
            number = (
                run_id.int + len(addresses)
            ) % 131070

            addresses[value] = str(IPv4Address(
                int(IPv4Address("198.18.0.1")) + number
            ))

        return addresses[value]

    for index, item in enumerate(items):
        source = item["source"]
        payload = deepcopy(item["payload"])

        occurred = base + timedelta(
            seconds=item["offset_seconds"]
        )

        digest = sha256(
            f"{run_id}:{index}".encode()
        ).hexdigest()

        payload.update({
            "synthetic": True,
            "generator": GENERATOR,
            "scenario": scenario["id"],
            "run_id": str(run_id),
        })

        if "src_ip" in payload:
            payload["src_ip"] = mapped_ip(
                payload["src_ip"]
            )

        data = payload.get("event_data")

        if isinstance(data, dict):
            if "IpAddress" in data:
                data["IpAddress"] = mapped_ip(
                    data["IpAddress"]
                )

            if "ScriptBlockId" in data:
                data["ScriptBlockId"] = str(uuid5(
                    run_id,
                    str(data["ScriptBlockId"]),
                ))

        if "record_id" in payload:
            key = (
                source,
                str(payload["record_id"]),
            )

            if key not in records:
                records[key] = (
                    run_id.int % 1_000_000_000_000
                ) * 1000 + len(records) + 1

            payload["record_id"] = records[key]

        if source == "linux.journald":
            payload["journal_cursor"] = (
                "lab-" + digest
            )

        if source == "nginx.access":
            payload["docker_log_id"] = digest

        if source == "docker.container":
            delta = occurred - epoch

            payload["docker_time_ns"] = (
                (delta.days * 86400 + delta.seconds)
                * 1_000_000_000
                + delta.microseconds * 1000
            )

            payload["container_id"] = sha256(
                (
                    str(run_id)
                    + ":"
                    + str(payload.get("container_id"))
                ).encode()
            ).hexdigest()

            payload["docker_event_id"] = digest
            payload["docker_log_id"] = digest

        prepared.append({
            "occurred_at": occurred.isoformat(),
            "severity": "info",
            "source": source,
            "message": "SIEM training: " + scenario["title"],
            "payload": payload,
        })

    return run_id, prepared


def connect(url, ca_file):
    parsed = urlsplit(url)

    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
    ):
        raise ValueError("HTTPS origin is required")

    return http.client.HTTPSConnection(
        parsed.hostname,
        parsed.port or 443,
        context=ssl.create_default_context(
            cafile=ca_file
        ),
        timeout=15,
    )


def send_batch(url, ca_file, token, events, interval):
    connection = connect(url, ca_file)
    accepted = 0
    agent_id = None

    try:
        for index, event in enumerate(events, 1):
            connection.request(
                "POST",
                "/ingest/events",
                body=json.dumps(event).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer " + token,
                },
            )

            response = connection.getresponse()
            body = response.read()

            if response.status != 201:
                raise RuntimeError(
                    f"Event {index}: HTTP {response.status}"
                )

            result = json.loads(body)
            current_agent = UUID(result["agent_id"])

            if (
                agent_id is not None
                and current_agent != agent_id
            ):
                raise RuntimeError("Agent identity changed")

            if result["payload"].get("synthetic") is not True:
                raise RuntimeError("Synthetic flag missing")

            agent_id = current_agent
            accepted += 1

            print(
                f"  [{accepted}/{len(events)}] "
                f"{event['source']}: HTTP 201"
            )

            if index < len(events):
                time.sleep(interval)

    finally:
        connection.close()
        print(f"Confirmed: {accepted}/{len(events)}")

    return agent_id


def print_catalog(scenarios):
    for group in CATEGORIES:
        print("\n" + group)

        for scenario in scenarios:
            if category(scenario) != group:
                continue

            print(
                "  "
                + scenario["id"]
                + " | "
                + scenario["title"]
                + f" | events={len(scenario['events'])}"
                + f" | expected={scenario['expected_windows']}"
            )


def choose(items, label):
    while True:
        value = input(label).strip()

        if value == "0":
            return None

        if value.isdigit():
            index = int(value) - 1

            if 0 <= index < len(items):
                return items[index]

        print("Некорректный выбор")


def choose_scenario(scenarios):
    print("\n========== SIEM LAB GENERATOR ==========")

    for index, group in enumerate(CATEGORIES, 1):
        count = sum(
            category(scenario) == group
            for scenario in scenarios
        )

        print(f"{index}. {group} ({count})")

    print("0. Выход")

    group = choose(CATEGORIES, "Категория: ")

    if group is None:
        return None

    selected = [
        scenario for scenario in scenarios
        if category(scenario) == group
    ]

    print("\n" + group)

    for index, scenario in enumerate(selected, 1):
        print(
            f"{index}. {scenario['title']} "
            f"[expected={scenario['expected_windows']}]"
        )

    print("0. Назад")

    return choose(selected, "Сценарий: ") or {}


def execute_scenario(scenario, args, token):
    run_id, events = build_batch(scenario)

    print("\n========== EXPERIMENT ==========")
    print("Scenario:", scenario["id"])
    print("Run ID:", run_id)
    print("Events:", len(events))
    print("Expected:", scenario["expected_windows"])

    if args.dry_run:
        print(json.dumps(
            events,
            ensure_ascii=False,
            indent=2,
        ))
        return

    agent_id = send_batch(
        args.url,
        args.ca_file,
        token,
        events,
        args.interval,
    )

    print("DELIVERY: SUCCESS")
    from urllib.parse import urlsplit

    address = urlsplit(args.url)
    web_url = (
        f"{address.scheme}://{address.netloc}"
        "/ui/lab/external"
    )

    print("\\nСобытия успешно отправлены в SIEM.")
    print(f"Эксперимент: {run_id}")
    print(f"Сценарий: {scenario['id']}")
    print("\\nПроверка результата в веб-интерфейсе:")
    print(web_url)
    print("Найдите эксперимент и нажмите «Проверить».")



def main():
    parser = argparse.ArgumentParser(
        description="SIEM external training generator"
    )

    parser.add_argument(
        "--catalog",
        default=str(Path(__file__).with_name(
            "siem_training_scenarios.json"
        )),
    )

    parser.add_argument(
        "--url",
        default="https://siem.lab.test:9443",
    )

    parser.add_argument("--ca-file")
    parser.add_argument("--scenario")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--interval", type=float, default=0.25
    )

    args = parser.parse_args()

    if not 0 <= args.interval <= 5:
        parser.error("--interval must be between 0 and 5")

    catalog = json.loads(
        Path(args.catalog).read_text(encoding="utf-8")
    )

    if catalog.get("catalog_version") != 1:
        raise SystemExit("Unsupported catalog version")

    scenarios = catalog["scenarios"]

    if args.list:
        print_catalog(scenarios)
        return

    token = None

    while True:
        if args.scenario:
            scenario = next(
                (
                    item for item in scenarios
                    if item["id"] == args.scenario
                ),
                None,
            )

            if scenario is None:
                raise SystemExit("Unknown scenario")

        else:
            scenario = choose_scenario(scenarios)

            if scenario is None:
                return

            if not scenario:
                continue

        if not args.dry_run and token is None:
            token = getpass.getpass(
                "Введите токен агента: "
            ).strip()

            if (
                not token.startswith("siem_agent_")
                or len(token) > 128
            ):
                raise SystemExit("Invalid token format")

        try:
            execute_scenario(scenario, args, token)

        except (
            OSError,
            ValueError,
            RuntimeError,
            http.client.HTTPException,
        ) as error:
            print("GENERATOR: FAILED")
            print(error)
            raise SystemExit(1)

        if args.scenario:
            return

        input("\nEnter — вернуться в меню...")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nGenerator stopped")
