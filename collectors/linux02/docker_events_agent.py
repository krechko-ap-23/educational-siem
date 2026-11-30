import argparse
import logging

from pathlib import Path

from docker_events_capture import capture_forever
from docker_events_delivery import (
    DeliveryClient,
    delivery_forever,
)
from docker_events_queue import DockerEventQueue


QUEUE_FILE = Path(
    "/var/lib/educational-siem-docker-events/queue.sqlite3"
)

TOKEN_FILE = Path(
    "/etc/educational-siem/agent-token"
)

CA_FILE = Path(
    "/etc/educational-siem/root-ca.crt"
)

SIEM_URL = "https://siem.lab.test:9443/ingest/events"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Educational SIEM Docker Events agent"
    )

    parser.add_argument(
        "role",
        choices=["capture", "deliver"],
    )

    parser.add_argument(
        "--queue",
        type=Path,
        default=QUEUE_FILE,
    )

    parser.add_argument(
        "--token-file",
        type=Path,
        default=TOKEN_FILE,
    )

    parser.add_argument(
        "--ca-file",
        type=Path,
        default=CA_FILE,
    )

    parser.add_argument(
        "--url",
        default=SIEM_URL,
    )

    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )

    queue = DockerEventQueue(args.queue)

    logging.info(
        "Docker Events agent started: %s",
        args.role,
    )

    if args.role == "capture":
        capture_forever(queue)

    else:
        token = args.token_file.read_text(
            encoding="utf-8"
        ).strip()

        client = DeliveryClient(
            token=token,
            ca_file=args.ca_file,
            url=args.url,
        )

        delivery_forever(queue, client)


if __name__ == "__main__":
    main()
