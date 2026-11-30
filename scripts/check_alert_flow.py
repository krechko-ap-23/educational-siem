import os
import json
import ssl
import subprocess
from datetime import datetime, timedelta, timezone
from getpass import getpass
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import (
    HTTPSHandler, ProxyHandler, Request, build_opener,
)
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
admin_token = (
    os.environ.get("SIEM_ADMIN_TOKEN")
    or getpass("Введите SIEM_ADMIN_TOKEN (ввод скрыт): ")
).strip()
if len(admin_token) < 32:
    raise SystemExit("Токен должен содержать не менее 32 символов.")

opener = build_opener(
    ProxyHandler({}),
    HTTPSHandler(context=ssl.create_default_context(
        cafile=str(ROOT / "certs" / "siem-lab-root.crt")
    )),
)
created = []
server_id = None


def call(method, path, body=None, token=None, expected=200):
    request = Request(
        "https://localhost:9443" + path,
        data=None if body is None else json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + (
                admin_token if token is None else token
            ),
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
    print(f"OK {status}: {method} {path}")
    return json.loads(raw) if raw else None


def create(resource, body):
    record = call("POST", "/" + resource, body, expected=201)
    created.append((resource, record["id"]))
    return record


def container_python(code, *arguments):
    result = subprocess.run(
        [
            "docker", "compose", "exec", "-T", "api",
            "python", "-c", code, *arguments,
        ],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    if result.returncode != 0:
        raise RuntimeError(
            "Ошибка команды внутри API. "
            "Для диагностики проверь docker compose logs --tail=50 api."
        )
    return result.stdout


try:
    server = create("servers", {
        "hostname": "alert-flow-" + uuid4().hex,
        "description": "Temporary HTTPS correlation test",
    })
    server_id = server["id"]
    agent = create("agents", {
        "server_id": server_id,
        "name": "alert-flow-agent",
    })
    issued = call("POST", f"/agents/{agent['id']}/token")
    agent_token = issued["token"]

    base = datetime.now(timezone.utc) - timedelta(minutes=3)
    event_ids = []

    for seconds in (0, 30, 60, 90, 120):
        event = call(
            "POST",
            "/ingest/events",
            {
                "occurred_at": (
                    base + timedelta(seconds=seconds)
                ).isoformat(),
                "severity": "warning",
                "source": "linux.journald",
                "message": "Synthetic SSH authentication failure",
                "payload": {
                    "journal_cursor": "test-" + uuid4().hex,
                    "event_type": "authentication_failure",
                    "service": "ssh",
                    "outcome": "failure",
                    "src_ip": "192.0.2.101",
                    "synthetic": True,
                },
            },
            token=agent_token,
            expected=201,
        )
        created.append(("events", event["id"]))
        event_ids.append(event["id"])

    # Каталог app подключается только для чтения:
    # используется текущий закоммиченный код корреляции.
    subprocess.run(
        [
            "docker", "compose", "run", "--rm", "--no-deps",
            "-v", str(ROOT / "backend" / "app") + ":/app/app:ro",
            "api", "python", "-m", "app.correlate",
            "--training", "--server-id", server_id,
        ],
        cwd=ROOT,
        check=True,
    )

    # Получаем ID только оповещений временного сервера.
    lookup = """
import json
import sys
from uuid import UUID
from sqlalchemy import select
from app.database import SessionLocal
from app.models import Alert

with SessionLocal() as db:
    ids = db.scalars(
        select(Alert.id).where(
            Alert.server_id == UUID(sys.argv[1]),
            Alert.rule_id == "ssh_failed_login_v1",
            Alert.synthetic.is_(True),
        )
    ).all()
    print(json.dumps([str(value) for value in ids]))
"""
    alert_ids = json.loads(container_python(lookup, server_id))
    assert len(alert_ids) == 1, "Ожидалось одно оповещение"

    alert = call("GET", f"/alerts/{alert_ids[0]}")
    assert alert["server_id"] == server_id
    assert alert["rule_id"] == "ssh_failed_login_v1"
    assert alert["synthetic"] is True
    assert alert["src_ip"] == "192.0.2.101"
    assert alert["event_count"] == 5
    assert len(alert["evidence_ids"]) == 5
    assert set(alert["evidence_ids"]) == set(event_ids)

    print("OK: оповещение содержит все пять отправленных событий.")

    from urllib.parse import urlencode

    def check_alerts(label, expected_ids, **filters):
        records = call("GET", "/alerts?" + urlencode(filters))
        actual = [record["id"] for record in records]
        assert actual == expected_ids, (
            f"{label}: expected {expected_ids}, got {actual}"
        )
        print("OK:", label)

    expected = [alert["id"]]

    check_alerts(
        "фильтр сервера", expected,
        server_id=server_id,
    )
    check_alerts(
        "все фильтры и точные границы времени", expected,
        server_id=server_id,
        rule_id="ssh_failed_login_v1",
        src_ip="192.0.2.101",
        synthetic="true",
        created_from=alert["created_at"],
        created_to=alert["created_at"],
    )
    check_alerts(
        "другой сервер", [],
        server_id=str(uuid4()),
    )
    check_alerts(
        "другое правило", [],
        server_id=server_id, rule_id="nonexistent-test-rule",
    )
    check_alerts(
        "другой IP", [],
        server_id=server_id, src_ip="192.0.2.102",
    )
    check_alerts(
        "исключение учебных оповещений", [],
        server_id=server_id, synthetic="false",
    )
    check_alerts(
        "страница с одним оповещением", expected,
        server_id=server_id, limit=1, offset=0,
    )
    check_alerts(
        "следующая страница пуста", [],
        server_id=server_id, limit=1, offset=1,
    )

    created_at = datetime.fromisoformat(
        alert["created_at"].replace("Z", "+00:00")
    )
    check_alerts(
        "нижняя граница исключает старое оповещение", [],
        server_id=server_id,
        created_from=(created_at + timedelta(seconds=1)).isoformat(),
    )
    check_alerts(
        "верхняя граница исключает новое оповещение", [],
        server_id=server_id,
        created_to=(created_at - timedelta(seconds=1)).isoformat(),
    )

    invalid_filters = [
        {"server_id": "invalid"},
        {"src_ip": "not-an-ip"},
        {"rule_id": ""},
        {"synthetic": "invalid"},
        {"created_from": "not-a-date"},
        {"created_to": "2026-01-01T00:00:00"},
        {
            "created_from": (
                created_at + timedelta(seconds=1)
            ).isoformat(),
            "created_to": created_at.isoformat(),
        },
        {"limit": 201},
        {"offset": -1},
    ]
    for filters in invalid_filters:
        call(
            "GET", "/alerts?" + urlencode(filters),
            expected=422,
        )

    print("OK: фильтры оповещений и валидация проверены.")

finally:
    # В API нет DELETE /alerts. Удаляем через БД только
    # учебные оповещения сервера, созданного этим запуском.
    if server_id is not None:
        cleanup = """
import sys
from uuid import UUID
from sqlalchemy import delete
from app.database import SessionLocal
from app.models import Alert

with SessionLocal.begin() as db:
    db.execute(
        delete(Alert).where(
            Alert.server_id == UUID(sys.argv[1]),
            Alert.rule_id == "ssh_failed_login_v1",
            Alert.synthetic.is_(True),
        )
    )
"""
        container_python(cleanup, server_id)

    while created:
        resource, record_id = created[-1]
        call("DELETE", f"/{resource}/{record_id}", expected=204)
        created.pop()

print("SUCCESS: HTTPS ingestion, correlation and alert reading passed.")
