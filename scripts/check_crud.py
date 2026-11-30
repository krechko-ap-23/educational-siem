import os
from getpass import getpass
import json
import ssl
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import (
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)
from uuid import uuid4


admin_token = (
    os.environ.get("SIEM_ADMIN_TOKEN")
    or getpass("Введите SIEM_ADMIN_TOKEN (ввод скрыт): ")
).strip()
if len(admin_token) < 32:
    raise SystemExit("Токен должен содержать не менее 32 символов.")

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://siem.lab.test:9443"
context = ssl.create_default_context(
    cafile=str(ROOT / "certs" / "siem-lab-root.crt")
)
opener = build_opener(
    ProxyHandler({}),
    HTTPSHandler(context=context),
)
created = []


def call(method, path, body=None, expected=200):
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = Request(
        BASE + path,
        data=data,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {admin_token}",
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

    result = json.loads(raw) if raw else None
    if status != expected:
        raise AssertionError(
            f"{method} {path}: expected {expected}, got {status}: {result}"
        )
    print(f"OK {status}: {method} {path}")
    return result


def create(resource, body):
    record = call("POST", f"/{resource}", body, expected=201)
    created.append((resource, record["id"]))
    return record


try:
    call("GET", "/health")
    call("GET", "/health/db")

    hostname = "crud-test-" + uuid4().hex
    server = create("servers", {
        "hostname": hostname,
        "ip_address": "192.0.2.10",
        "description": "Temporary CRUD test",
    })
    sid = server["id"]

    call("POST", "/servers", {"hostname": hostname}, expected=409)
    call("POST", "/servers", {
        "hostname": "invalid-" + uuid4().hex,
        "ip_address": "not-an-ip",
    }, expected=422)
    call("POST", "/servers", {
        "hostname": "extra-" + uuid4().hex,
        "unexpected": True,
    }, expected=422)

    agent = create("agents", {
        "server_id": sid,
        "name": "crud-test-agent",
        "version": "0.1.0",
    })
    aid = agent["id"]

    call("POST", "/agents", {
        "server_id": str(uuid4()),
        "name": "missing-parent",
    }, expected=409)

    event_body = {
        "agent_id": aid,
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "severity": "info",
        "source": "crud-test",
        "message": "Temporary test event",
        "payload": {"test": True},
    }
    event = create("events", event_body)
    eid = event["id"]

    call("POST", "/events", {
        **event_body,
        "severity": "invalid",
    }, expected=422)
    call("POST", "/events", {
        **event_body,
        "occurred_at": "2026-11-09T12:00:00",
    }, expected=422)

    for resource, record in (
        ("servers", server),
        ("agents", agent),
        ("events", event),
    ):
        fetched = call("GET", f"/{resource}/{record['id']}")
        assert fetched["id"] == record["id"]

        page = call("GET", f"/{resource}?limit=1&offset=0")
        assert isinstance(page, list) and len(page) <= 1

        call("GET", f"/{resource}?limit=201", expected=422)
        call("GET", f"/{resource}/{uuid4()}", expected=404)

    changed = call("PATCH", f"/servers/{sid}", {
        "description": "Updated",
    })
    assert changed["description"] == "Updated"
    assert changed["hostname"] == hostname

    cleared = call("PATCH", f"/servers/{sid}", {"description": None})
    assert cleared["description"] is None
    call("PATCH", f"/servers/{sid}", {"hostname": None}, expected=422)

    changed = call("PATCH", f"/agents/{aid}", {"version": "0.2.0"})
    assert changed["version"] == "0.2.0"

    changed = call("PATCH", f"/events/{eid}", {
        "severity": "warning",
        "payload": {"test": True, "updated": True},
    })
    assert changed["severity"] == "warning"
    assert changed["payload"]["updated"] is True
    call("PATCH", f"/events/{eid}", {"payload": None}, expected=422)

    call("DELETE", f"/servers/{sid}", expected=409)
    call("DELETE", f"/agents/{aid}", expected=409)
    call("GET", "/servers/not-a-uuid", expected=422)

    while created:
        resource, record_id = created[-1]
        call("DELETE", f"/{resource}/{record_id}", expected=204)
        created.pop()
        call("GET", f"/{resource}/{record_id}", expected=404)
        call("DELETE", f"/{resource}/{record_id}", expected=404)

    print("\nSUCCESS: CRUD, validation and foreign-key checks passed.")
finally:
    cleanup_failed = False
    for resource, record_id in reversed(created):
        try:
            call("DELETE", f"/{resource}/{record_id}", expected=204)
        except Exception as error:
            cleanup_failed = True
            print(f"CLEANUP FAILED: {resource}/{record_id}: {error}")
    if cleanup_failed:
        raise RuntimeError("Some temporary records could not be removed.")
