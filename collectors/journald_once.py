import fcntl
import json
import os
import ssl
import sys
import subprocess
import tempfile
import re
from ipaddress import ip_address
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.request import (
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)



sys.path.insert(
    0, str(Path(__file__).resolve().parent)
)

from collector_config import (
    NoRedirect,
    agent_config_path,
    ca_path,
    configured_path,
    ingest_url,
    state_dir,
)

PROJECT_DIR = Path(__file__).resolve().parent.parent
LOCAL_DIR = state_dir(PROJECT_DIR / ".siem-local")
CURSOR_PATH = LOCAL_DIR / "journald.cursor"

SEVERITY = {
    "0": "critical",
    "1": "critical",
    "2": "critical",
    "3": "error",
    "4": "warning",
    "5": "info",
    "6": "info",
    "7": "debug",
}


def read_records(cursor):
    result = subprocess.run(
        [
            "journalctl",
            "--identifier=educational-siem",
            "--after-cursor=" + cursor,
            "--no-pager",
            "--output=json",
        ],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return [
        json.loads(line)
        for line in result.stdout.splitlines()
        if line.strip()
    ]

def authentication_fields(message):
    training_prefix = "SIEM_TRAINING "
    synthetic = message.startswith(training_prefix)
    text = (
        message[len(training_prefix):]
        if synthetic
        else message
    )

    match = re.fullmatch(
        r"Failed password for "
        r"(?:invalid user )?"
        r"(?P<username>\S+) "
        r"from (?P<src_ip>\S+) "
        r"port (?P<port>\d+) ssh2",
        text,
    )

    if match is None:
        return {}

    try:
        source_ip = str(ip_address(match["src_ip"]))
        source_port = int(match["port"])
    except ValueError:
        return {}

    if not 1 <= source_port <= 65535:
        return {}

    return {
        "event_type": "authentication_failure",
        "service": "ssh",
        "outcome": "failure",
        "username": match["username"],
        "src_ip": source_ip,
        "src_port": source_port,
        "synthetic": synthetic,
    }

def normalize(record):
    message = record.get("MESSAGE")
    if not isinstance(message, str) or not message:
        raise ValueError("Ожидалось непустое текстовое MESSAGE")

    priority = str(record.get("PRIORITY", "6"))
    if priority not in SEVERITY:
        raise ValueError("Неизвестный уровень PRIORITY")

    occurred_at = (
        datetime(1970, 1, 1, tzinfo=timezone.utc)
        + timedelta(
            microseconds=int(record["__REALTIME_TIMESTAMP"])
        )
    )

    return {
        "occurred_at": occurred_at.isoformat(),
        "severity": SEVERITY[priority],
        "source": "linux.journald",
        "message": message,
        "payload": {
            "journal_cursor": record["__CURSOR"],
            "hostname": record.get("_HOSTNAME"),
            "identifier": record.get("SYSLOG_IDENTIFIER"),
            "priority": priority,
            "pid": record.get("_PID"),
            "transport": record.get("_TRANSPORT"),
            **authentication_fields(message),
        },
    }


def save_cursor(cursor):
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=LOCAL_DIR,
            prefix="cursor-",
            delete=False,
        ) as output:
            temporary_path = Path(output.name)
            output.write(cursor + "\n")
            output.flush()
            os.fsync(output.fileno())

        os.replace(temporary_path, CURSOR_PATH)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def collect():
    cursor = CURSOR_PATH.read_text().strip()
    if not cursor:
        raise RuntimeError("Файл курсора пуст")

    config = json.loads(
        agent_config_path(LOCAL_DIR / "journald.json").read_text()
    )
    records = read_records(cursor)

    if not records:
        print("Новых записей нет.")
        return

    client = build_opener(
        ProxyHandler({}),
        NoRedirect(),
        HTTPSHandler(context=ssl.create_default_context(
            cafile=str(ca_path(PROJECT_DIR / "certs/siem-lab-root.crt"))
        )),
    )

    sent = 0
    for record in records:
        event = normalize(record)
        request = Request(
            ingest_url("https://localhost:9443/ingest/events"),
            data=json.dumps(event).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + config["token"],
            },
            method="POST",
        )

        with client.open(request, timeout=15) as response:
            if response.status not in (200, 201):
                raise RuntimeError(
                    f"Неожиданный HTTP-статус: {response.status}"
                )
            saved = json.load(response)

        if saved["agent_id"] != config["agent_id"]:
            raise RuntimeError("Ответ содержит другого агента")

        if saved["payload"].get("journal_cursor") != record["__CURSOR"]:
            raise RuntimeError("Курсор в ответе не совпал")

        save_cursor(record["__CURSOR"])
        sent += 1
        print("Отправлено:", saved["id"], saved["severity"])

    print("Всего отправлено:", sent)


def main():
    with (LOCAL_DIR / "journald.lock").open("a") as lock:
        try:
            fcntl.flock(
                lock.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )
        except BlockingIOError:
            print("Другой экземпляр сборщика уже работает.")
            return

        collect()


if __name__ == "__main__":
    main()
