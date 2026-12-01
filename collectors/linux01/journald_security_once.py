import fcntl
import json
import os
import re
import ssl
import sys
import subprocess
import tempfile

from ipaddress import ip_address
from pathlib import Path
from urllib.request import (
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)


sys.path.insert(
    0, str(Path(__file__).resolve().parents[1])
)

from collector_config import (
    NoRedirect,
    agent_config_path,
    ca_path,
    configured_path,
    ingest_url,
    state_dir,
)

from journald_once import LOCAL_DIR, PROJECT_DIR, normalize
from sudo_normalizer import (
    normalize_sudo,
    sanitize_sudo_message,
)



SIEM_URL = "https://siem.lab.test:9443/ingest/events"

SOURCES = {
    "ssh": "sshd",
    "sudo": "sudo",
}


def read_records(identifier, cursor):
    result = subprocess.run(
        [
            "journalctl",
            "-q",
            f"--identifier={identifier}",
            f"--after-cursor={cursor}",
            "--no-pager",
            "--output=json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )

    return [
        json.loads(line)
        for line in result.stdout.splitlines()
        if line.strip()
    ]


def security_fields(source, message):
    if source == "ssh":
        fields = {
            "service": "ssh",
            "event_type": "ssh_log",
            "synthetic": False,
        }

        match = re.match(
            r"^(Accepted|Failed) (\S+) for "
            r"(?:invalid user )?(\S+) "
            r"from (\S+) port (\d+)\b",
            message,
        )

        if match:
            action, method, username, address, port = match.groups()

            try:
                address = str(ip_address(address))
                port = int(port)

                if not 1 <= port <= 65535:
                    return fields
            except ValueError:
                return fields

            successful = action == "Accepted"

            fields.update({
                "event_type": (
                    "authentication_success"
                    if successful
                    else "authentication_failure"
                ),
                "outcome": "success" if successful else "failure",
                "username": username,
                "src_ip": address,
                "src_port": port,
                "auth_method": method,
            })

        return fields

    return normalize_sudo(message)


def save_cursor(path, cursor):
    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=LOCAL_DIR,
            prefix="security-cursor-",
            delete=False,
        ) as output:
            temporary_path = Path(output.name)
            output.write(cursor + "\n")
            output.flush()
            os.fsync(output.fileno())

        os.replace(temporary_path, path)

    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def collect():
    config = json.loads(
        agent_config_path(LOCAL_DIR / "journald.json").read_text()
    )

    client = build_opener(
        ProxyHandler({}),
        NoRedirect(),
        HTTPSHandler(
            context=ssl.create_default_context(
                cafile=str(
                    ca_path(PROJECT_DIR / "certs/siem-lab-root.crt")
                )
            )
        ),
    )

    total = 0

    for source, identifier in SOURCES.items():
        cursor_path = LOCAL_DIR / f"journald-{source}.cursor"

        cursor = cursor_path.read_text().strip()

        if not cursor:
            raise RuntimeError(f"Пустой курсор: {source}")

        records = read_records(identifier, cursor)

        if not records:
            print(f"{source}: новых записей нет")
            continue

        for record in records:
            event = normalize(record)

            event["payload"].update(
                security_fields(source, event["message"])
            )

            if source == "sudo":
                event["message"] = sanitize_sudo_message(
                    event["message"]
                )

            event["payload"]["journal_stream"] = source

            request = Request(
                ingest_url(SIEM_URL),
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

            save_cursor(cursor_path, record["__CURSOR"])

            total += 1

            print(
                f"{source}: отправлено событие "
                f"{saved['id']} ({saved['severity']})"
            )

    print("Всего отправлено:", total)


def main():
    lock_path = LOCAL_DIR / "journald-security.lock"

    with lock_path.open("a") as lock:
        try:
            fcntl.flock(
                lock.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )
        except BlockingIOError:
            print("Сборщик безопасности уже работает")
            return

        collect()


if __name__ == "__main__":
    main()
