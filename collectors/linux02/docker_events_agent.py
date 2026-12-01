import argparse
import logging
import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collector_config import (
    ca_path,
    ingest_url,
    read_agent_credentials,
    state_dir,
)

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
        default=state_dir(QUEUE_FILE.parent) / QUEUE_FILE.name,
    )

    parser.add_argument(
        "--token-file",
        type=Path,
        default=TOKEN_FILE,
    )

    parser.add_argument(
        "--agent-config",
        type=Path,
        default=None,
    )

    parser.add_argument(
        "--ca-file",
        type=Path,
        default=ca_path(CA_FILE),
    )

    parser.add_argument(
        "--url",
        default=ingest_url(SIEM_URL),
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
        token, agent_id = read_agent_credentials(
            args.token_file,
            config_file=args.agent_config,
        )

        client = DeliveryClient(
            token=token,
            ca_file=args.ca_file,
            url=args.url,
            expected_agent_id=agent_id,
        )

        delivery_forever(queue, client)


if __name__ == "__main__":
    main()
