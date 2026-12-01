import hashlib
import json
import os
import re
import sys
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

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collector_config import (
    NoRedirect,
    ca_path,
    configured_path,
    ingest_url,
    read_agent_credentials,
    state_dir,
)

from docker_log_parser import parse_docker_log_line


COMPOSE_DIR = configured_path(
    "SIEM_NGINX_COMPOSE_DIR",
    "/home/siemadmin/siem-nginx",
)

NGINX_SERVICE = os.getenv("SIEM_NGINX_SERVICE", "nginx")

if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", NGINX_SERVICE):
    raise ValueError("Invalid Nginx Compose service name")
STATE_FILE = (
    state_dir("/var/lib/educational-siem")
    / "linux02-nginx-cursor.json"
)
TOKEN_FILE = "/etc/educational-siem/agent-token"
CA_FILE = ca_path("/etc/educational-siem/root-ca.crt")
SIEM_URL = ingest_url("https://siem.lab.test:9443/ingest/events")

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
        ["docker", "compose", "ps", "-q", NGINX_SERVICE],
        cwd=COMPOSE_DIR,
        capture_output=True,
        text=True,
        check=True,
    )

    value = result.stdout.strip()

    if not re.fullmatch(r"[a-f0-9]{12,64}", value):
        raise RuntimeError(
            "Expected exactly one running Nginx container"
        )

    return value


def read_container_name(cid):
    result = subprocess.run(
        [
            "docker", "inspect",
            "--format", "{{.Name}}",
            cid,
        ],
        capture_output=True,
        text=True,
        check=True,
    )

    name = result.stdout.strip()

    if not re.fullmatch(r"/[A-Za-z0-9][A-Za-z0-9_.-]*", name):
        raise RuntimeError("Invalid container name")

    return name[1:]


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

    token, agent_id = read_agent_credentials(TOKEN_FILE)
    name = read_container_name(cid)

    context = ssl.create_default_context(cafile=str(CA_FILE))

    client = build_opener(
        ProxyHandler({}),
        NoRedirect(),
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
            container_name=name,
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

            saved = json.load(response)

        if (
            not isinstance(saved, dict)
            or not saved.get("id")
            or saved.get("source") != event["source"]
            or not isinstance(saved.get("payload"), dict)
            or saved["payload"].get("docker_log_id")
                != event["payload"]["docker_log_id"]
            or (
                agent_id is not None
                and saved.get("agent_id") != agent_id
            )
        ):
            raise RuntimeError("SIEM response mismatch")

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
