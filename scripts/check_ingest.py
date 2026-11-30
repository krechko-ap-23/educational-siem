import os
import json
import ssl
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import (
    HTTPSHandler, ProxyHandler, Request, build_opener,
)
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
BASE = "https://siem.lab.test:9443"
admin_token = (
    os.environ.get("SIEM_ADMIN_TOKEN")
    or getpass("Введите SIEM_ADMIN_TOKEN (ввод скрыт): ")
).strip()

if len(admin_token) < 32:
    raise SystemExit("Токен должен содержать не менее 32 символов.")

context = ssl.create_default_context(
    cafile=str(ROOT / "certs" / "siem-lab-root.crt")
)
opener = build_opener(
    ProxyHandler({}),
    HTTPSHandler(context=context),
)
created = []


def call(method, path, token, body=None, expected=200):
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"

    request = Request(
        BASE + path,
        data=None if body is None else json.dumps(body).encode("utf-8"),
        headers=headers,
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

    result = json.loads(raw) if raw else None
    print(f"OK {status}: {method} {path}")
    return result


def create(resource, body):
    record = call(
        "POST", f"/{resource}", admin_token, body, expected=201
    )
    created.append((resource, record["id"]))
    return record


try:
    server = create("servers", {
        "hostname": "ingest-test-" + uuid4().hex,
        "description": "Temporary ingest test",
    })
    agent = create("agents", {
        "server_id": server["id"],
        "name": "ingest-test-agent",
    })

    issued = call(
        "POST",
        f"/agents/{agent['id']}/token",
        admin_token,
    )
    agent_token = issued["token"]

    body = {
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "severity": "info",
        "source": "linux.journald",
        "message": "Synthetic ingest verification",
        "payload": {
            "journal_cursor": "test-" + uuid4().hex,
            "synthetic": True,
        },
    }

    call("POST", "/ingest/events", None, body, expected=401)
    call(
        "POST", "/ingest/events",
        "siem_agent_" + uuid4().hex,
        body, expected=401,
    )

    event = call(
        "POST", "/ingest/events", agent_token, body, expected=201
    )
    created.append(("events", event["id"]))
    assert event["agent_id"] == agent["id"]

    repeated = call(
        "POST", "/ingest/events", agent_token, body, expected=200
    )
    assert repeated["id"] == event["id"], "Повтор создал другой ID"

    agent_path = f"/agents/{agent['id']}"

    disabled = call(
        "PATCH", agent_path, admin_token,
        {"is_active": False},
    )
    assert disabled["is_active"] is False

    fetched = call("GET", agent_path, admin_token)
    assert fetched["is_active"] is False

    call(
        "POST", "/ingest/events", agent_token,
        body, expected=401,
    )
    call(
        "POST", agent_path + "/token", admin_token,
        expected=409,
    )

    enabled = call(
        "PATCH", agent_path, admin_token,
        {"is_active": True},
    )
    assert enabled["is_active"] is True

    restored = call(
        "POST", "/ingest/events", agent_token,
        body, expected=200,
    )
    assert restored["id"] == event["id"]

    for invalid in (None, "false", 0):
        call(
            "PATCH", agent_path, admin_token,
            {"is_active": invalid}, expected=422,
        )

    fetched = call("GET", agent_path, admin_token)
    assert fetched["is_active"] is True

    print("OK: отключение, включение и валидация состояния агента.")

    old_token = agent_token
    rotated = call(
        "POST", agent_path + "/token", admin_token,
    )
    agent_token = rotated["token"]

    assert rotated["agent_id"] == agent["id"]
    assert agent_token != old_token, "Токен не изменился"

    call(
        "POST", "/ingest/events", old_token,
        body, expected=401,
    )
    accepted = call(
        "POST", "/ingest/events", agent_token,
        body, expected=200,
    )
    assert accepted["id"] == event["id"]

    print("OK: старый токен отклонён, новый токен работает.")



    call(
        "POST", "/ingest/events", agent_token,
        {**body, "message": "Changed message"},
        expected=409,
    )
    call(
        "POST", "/ingest/events", agent_token,
        {**body, "payload": {"synthetic": True}},
        expected=422,
    )

    saved = call(
        "GET", f"/events/{event['id']}", admin_token
    )
    assert saved["message"] == body["message"]
    assert saved["payload"] == body["payload"]

    # После удаления оригинала следующий GET проверяет, что
    # повтор вернул именно ту же запись.
    call(
        "DELETE", f"/events/{event['id']}",
        admin_token, expected=204,
    )
    created.pop()
    call(
        "GET", f"/events/{repeated['id']}",
        admin_token, expected=404,
    )

    while created:
        resource, record_id = created[-1]
        call(
            "DELETE", f"/{resource}/{record_id}",
            admin_token, expected=204,
        )
        created.pop()

    print("\nSUCCESS: ingest authentication and deduplication passed.")
finally:
    cleanup_failed = False
    for resource, record_id in reversed(created):
        try:
            call(
                "DELETE", f"/{resource}/{record_id}",
                admin_token, expected=204,
            )
        except Exception:
            cleanup_failed = True
            print(f"CLEANUP FAILED: {resource}/{record_id}")

    if cleanup_failed:
        raise RuntimeError("Some temporary records could not be removed.")
