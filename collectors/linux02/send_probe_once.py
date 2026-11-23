import json
import ssl
import subprocess
import sys
from pathlib import Path
from urllib.request import (
    Request, ProxyHandler, HTTPSHandler, build_opener
)

from docker_log_parser import parse_docker_log_line

SIEM_URL = "https://siem.lab.test:9443/ingest/events"
CA_FILE = "/etc/educational-siem/root-ca.crt"
TOKEN_FILE = "/etc/educational-siem/agent-token"
COMPOSE_DIR = "/home/siemadmin/siem-nginx"


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Укажи идентификатор тестового запроса")

    marker = sys.argv[1]

    result = subprocess.run(
        [
            "docker", "compose", "logs",
            "--timestamps",
            "--no-log-prefix",
            "--tail=200",
            "nginx",
        ],
        cwd=COMPOSE_DIR,
        capture_output=True,
        text=True,
        check=True,
    )

    matches = []

    for line in result.stdout.splitlines():
        event = parse_docker_log_line(line)

        if (
            event is not None
            and event["source"] == "nginx.access"
            and marker in event["payload"].get("url_path", "")
        ):
            matches.append(event)

    if len(matches) != 1:
        raise SystemExit(
            f"Ожидалось одно событие, найдено: {len(matches)}"
        )

    context = ssl.create_default_context(cafile=CA_FILE)
    client = build_opener(
        ProxyHandler({}),
        HTTPSHandler(context=context),
    )

    token = Path(TOKEN_FILE).read_text().strip()

    request = Request(
        SIEM_URL,
        data=json.dumps(matches[0]).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + token,
        },
        method="POST",
    )

    with client.open(request, timeout=15) as response:
        saved = json.load(response)

        print("HTTP status:", response.status)
        print("Event ID:", saved["id"])
        print("Source:", saved["source"])


if __name__ == "__main__":
    main()
