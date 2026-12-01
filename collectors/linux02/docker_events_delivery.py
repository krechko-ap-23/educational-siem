import json
import logging
import ssl
import sys
import time

from http.client import HTTPException
from urllib.error import HTTPError, URLError
from pathlib import Path
from urllib.request import (
    HTTPSHandler,
    HTTPRedirectHandler,
    ProxyHandler,
    Request,
    build_opener,
)
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collector_config import validate_ingest_url


LOGGER = logging.getLogger(__name__)

SIEM_URL = "https://siem.lab.test:9443/ingest/events"
REQUEST_TIMEOUT = 15
MAX_RESPONSE_BYTES = 65536
RETRY_SECONDS = 5


class DeliveryError(RuntimeError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(
        self, req, fp, code, msg, headers, newurl
    ):
        return None


def valid_uuid(value):
    if not isinstance(value, str):
        return False

    try:
        UUID(value)
        return True
    except ValueError:
        return False


class DeliveryClient:
    def __init__(
        self,
        token,
        ca_file,
        url=SIEM_URL,
        opener=None,
        expected_agent_id=None,
    ):
        try:
            validate_ingest_url(url)
        except ValueError:
            raise ValueError(
                "HTTPS endpoint required"
            ) from None

        if (
            expected_agent_id is not None
            and not valid_uuid(expected_agent_id)
        ):
            raise ValueError("Invalid expected agent ID")

        self.expected_agent_id = expected_agent_id

        self.token = token.strip()
        self.url = url

        if (
            not self.token
            or not self.token.isascii()
            or any(
                ord(char) <= 32 or ord(char) == 127
                for char in self.token
            )
        ):
            raise ValueError("Invalid agent token")

        if opener is None:
            context = ssl.create_default_context(
                cafile=str(ca_file)
            )

            opener = build_opener(
                ProxyHandler({}),
                HTTPSHandler(context=context),
                NoRedirect(),
            )

        self.opener = opener

    def send(self, event):
        request = Request(
            self.url,
            data=json.dumps(
                event,
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + self.token,
            },
            method="POST",
        )

        try:
            with self.opener.open(
                request,
                timeout=REQUEST_TIMEOUT,
            ) as response:
                if response.status not in (200, 201):
                    raise DeliveryError(
                        f"Unexpected HTTP {response.status}"
                    )

                raw = response.read(
                    MAX_RESPONSE_BYTES + 1
                )

        except HTTPError as error:
            code = error.code
            error.close()

            raise DeliveryError(
                f"HTTP {code}"
            ) from None

        except (
            URLError,
            TimeoutError,
            OSError,
            HTTPException,
        ) as error:
            raise DeliveryError(
                type(error).__name__
            ) from None

        if len(raw) > MAX_RESPONSE_BYTES:
            raise DeliveryError(
                "Response is too large"
            )

        try:
            saved = json.loads(raw)
        except (
            json.JSONDecodeError,
            UnicodeDecodeError,
        ):
            raise DeliveryError(
                "Invalid API response"
            ) from None

        if not isinstance(saved, dict):
            raise DeliveryError(
                "Invalid API response object"
            )

        payload = saved.get("payload")

        if not isinstance(payload, dict):
            raise DeliveryError(
                "Missing response payload"
            )

        expected = event["payload"]

        if (
            saved.get("source") != event["source"]
            or not valid_uuid(saved.get("id"))
            or not valid_uuid(saved.get("agent_id"))
            or (
                self.expected_agent_id is not None
                and saved.get("agent_id") != self.expected_agent_id
            )
            or payload.get("docker_event_id")
                != expected["docker_event_id"]
            or payload.get("docker_log_id")
                != expected["docker_log_id"]
            or payload.get("docker_time_ns")
                != expected["docker_time_ns"]
        ):
            raise DeliveryError(
                "Event confirmation mismatch"
            )

        return saved


def deliver_pending(queue, client, limit=100):
    sent = 0

    for event in queue.pending(limit):
        client.send(event)

        event_id = event["payload"]["docker_event_id"]

        if not queue.acknowledge(event_id):
            raise RuntimeError(
                "Queue acknowledgement failed"
            )

        sent += 1

    return sent


def delivery_forever(queue, client):
    while True:
        try:
            sent = deliver_pending(queue, client)

            if sent:
                queue.prune()

                LOGGER.info(
                    "Delivered: %s; pending: %s",
                    sent,
                    queue.pending_count(),
                )

            else:
                time.sleep(1)

        except DeliveryError as error:
            LOGGER.warning(
                "Delivery failed: %s; pending: %s",
                error,
                queue.pending_count(),
            )

            time.sleep(RETRY_SECONDS)
