import json
import ssl
from datetime import datetime, timedelta, timezone
from getpass import getpass
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import (
    HTTPSHandler, ProxyHandler, Request, build_opener,
)
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
token = getpass("Введите SIEM_ADMIN_TOKEN (ввод скрыт): ")
if len(token) < 32:
    raise SystemExit("Токен должен содержать не менее 32 символов.")

opener = build_opener(
    ProxyHandler({}),
    HTTPSHandler(context=ssl.create_default_context(
        cafile=str(ROOT / "certs" / "siem-lab-root.crt")
    )),
)
created = []


def call(method, path, body=None, expected=200):
    request = Request(
        "https://localhost:9443" + path,
        data=None if body is None else json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + token,
        },
        method=method,
    )
    try:
        with opener.open(request, timeout=15) as response:
            status = response.status
            raw = response.read()
    except HTTPError as error:
        status = error.code
        raw = error.read()

    if status != expected:
        raise AssertionError(
            f"{method} {path}: expected {expected}, got {status}"
        )
    return json.loads(raw) if raw else None


def create(resource, body):
    record = call("POST", "/" + resource, body, expected=201)
    created.append((resource, record["id"]))
    return record


def check(label, expected_ids, **filters):
    records = call("GET", "/events?" + urlencode(filters))
    actual = [record["id"] for record in records]
    assert actual == expected_ids, (
        f"{label}: expected {expected_ids}, got {actual}"
    )
    print("OK:", label)


try:
    servers = [
        create("servers", {"hostname": "filters-" + uuid4().hex})
        for _ in range(2)
    ]
    agents = [
        create("agents", {
            "server_id": servers[index]["id"],
            "name": "filter-agent",
        })
        for index in (0, 0, 1)
    ]

    base = datetime.now(timezone.utc).replace(microsecond=0)
    source = "filter-test-" + uuid4().hex
    events = []

    for agent_index, seconds, severity, event_source in (
        (0, 0, "info", source),
        (0, 30, "warning", source),
        (1, 60, "warning", source),
        (2, 90, "warning", source),
        (0, 120, "error", source + "-other"),
    ):
        events.append(create("events", {
            "agent_id": agents[agent_index]["id"],
            "occurred_at": (
                base + timedelta(seconds=seconds)
            ).isoformat(),
            "severity": severity,
            "source": event_source,
            "message": "Temporary event filter test",
            "payload": {"synthetic": True},
        }))

    ids = [event["id"] for event in events]
    sid = servers[0]["id"]
    aid = agents[0]["id"]

    check("сервер и сортировка", [
        ids[4], ids[2], ids[1], ids[0],
    ], server_id=sid)

    check("агент", [
        ids[4], ids[1], ids[0],
    ], agent_id=aid)

    check("уровень", [
        ids[2], ids[1],
    ], server_id=sid, severity="warning")

    check("источник", [
        ids[2], ids[1], ids[0],
    ], server_id=sid, source=source)

    start = (base + timedelta(seconds=30)).isoformat()
    end = (base + timedelta(seconds=60)).isoformat()

    check("обе границы времени включены", [
        ids[2], ids[1],
    ], server_id=sid, occurred_from=start, occurred_to=end)

    check("все фильтры одновременно", [
        ids[1],
    ], server_id=sid, agent_id=aid, severity="warning",
        source=source, occurred_from=start, occurred_to=end)

    check("несовместимые сервер и агент", [],
          server_id=servers[1]["id"], agent_id=aid)

    check("неизвестный сервер", [], server_id=str(uuid4()))

    check("страница результатов", [ids[2]],
          server_id=sid, limit=1, offset=1)

    invalid_filters = [
        {"server_id": "invalid"},
        {"agent_id": "invalid"},
        {"severity": "invalid"},
        {"occurred_from": "not-a-date"},
        {"occurred_from": "2026-01-01T00:00:00"},
        {"occurred_from": end, "occurred_to": start},
    ]
    for filters in invalid_filters:
        call(
            "GET", "/events?" + urlencode(filters),
            expected=422,
        )
        print("OK 422:", ", ".join(filters))

finally:
    failures = []
    for resource, record_id in reversed(created):
        try:
            call(
                "DELETE", f"/{resource}/{record_id}",
                expected=204,
            )
        except Exception:
            failures.append(f"{resource}/{record_id}")

    if failures:
        raise RuntimeError(
            "Не удалось удалить тестовые записи: "
            + ", ".join(failures)
        )
    print("OK: временные записи удалены.")

print("SUCCESS: event filtering, ordering and validation passed.")
