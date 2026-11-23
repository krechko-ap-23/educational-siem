import hashlib
import json
import os
import ssl
import subprocess
import tempfile
import time
from datetime import datetime
from pathlib import Path
from urllib.request import (
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from docker_log_parser import parse_docker_log_line


COMPOSE_DIR = "/home/siemadmin/siem-nginx"
STATE_FILE = Path(
    "/var/lib/educational-siem/linux02-nginx-cursor.json"
)
TOKEN_FILE = "/etc/educational-siem/agent-token"
CA_FILE = "/etc/educational-siem/root-ca.crt"
SIEM_URL = "https://siem.lab.test:9443/ingest/events"

def make_docker_log_id(cid, line):
    return hashlib.sha256(
        f"{cid}\n{line}".encode("utf-8")
    ).hexdigest()

def timestamp_ns(line):
    stamp = line.split(" ", 1)[0]

    if not stamp.endswith("Z"):
        raise ValueError("Ожидается UTC timestamp Docker")

    whole, _, fraction = stamp[:-1].partition(".")
    seconds = int(
        datetime.fromisoformat(whole + "+00:00").timestamp()
    )
    nanoseconds = int(fraction.ljust(9, "0")[:9]) if fraction else 0

    return seconds * 1_000_000_000 + nanoseconds


def save_state(state):
    STATE_FILE.parent.mkdir(
        parents=True, exist_ok=True, mode=0o700
    )

    temporary = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=STATE_FILE.parent,
            delete=False,
        ) as output:
            temporary = Path(output.name)
            os.chmod(temporary, 0o600)
            json.dump(state, output)
            output.flush()
            os.fsync(output.fileno())

        os.replace(temporary, STATE_FILE)

    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def container_id():
    result = subprocess.run(
        ["docker", "compose", "ps", "-q", "nginx"],
        cwd=COMPOSE_DIR,
        capture_output=True,
        text=True,
        check=True,
    )

    value = result.stdout.strip()

    if not value:
        raise RuntimeError("Контейнер Nginx не запущен")

    return value


def read_logs(cid, last_ns):
    command = ["docker", "logs", "--timestamps"]

    if last_ns:
        since = max(0, last_ns // 1_000_000_000 - 2)
        command += ["--since", str(since)]

    command.append(cid)

    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=True,
    )

    records = []

    for line in result.stdout.splitlines():
        try:
            ns = timestamp_ns(line)
        except ValueError:
            continue

        digest = hashlib.sha256(
            line.encode("utf-8")
        ).hexdigest()

        records.append((ns, digest, line))

    return sorted(records)


def main():
    cid = container_id()

    if STATE_FILE.exists():
        state = json.loads(STATE_FILE.read_text())
    else:
        state = {
            "container_id": cid,
            "last_ns": time.time_ns(),
            "hashes": [],
        }
        save_state(state)
        print("Позиция чтения создана")
        print("Исторические журналы пропущены")
        return

    if state["container_id"] != cid:
        state = {
            "container_id": cid,
            "last_ns": 0,
            "hashes": [],
        }

    token = Path(TOKEN_FILE).read_text().strip()

    context = ssl.create_default_context(cafile=CA_FILE)

    client = build_opener(
        ProxyHandler({}),
        HTTPSHandler(context=context),
    )

    sent = 0

    for ns, digest, line in read_logs(
        cid, state["last_ns"]
    ):
        last_ns = state["last_ns"]

        if ns < last_ns:
            continue

        if ns == last_ns and digest in state["hashes"]:
            continue

        event = parse_docker_log_line(
            line,
            container_name="siem-nginx-nginx-1",
        )

        if event is None:
            continue

        event["payload"]["docker_log_id"] = make_docker_log_id(
            cid, line
        )

        request = Request(
            SIEM_URL,
            data=json.dumps(event).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + token,
            },
            method="POST",
        )

        with client.open(request, timeout=15) as response:
            if response.status not in (200, 201):
                raise RuntimeError(
                    f"Ошибка доставки: HTTP {response.status}"
                )

        if ns > last_ns:
            state["last_ns"] = ns
            state["hashes"] = [digest]
        else:
            state["hashes"].append(digest)

        save_state(state)
        sent += 1

    print(f"Отправлено новых событий: {sent}")


if __name__ == "__main__":
    main()
