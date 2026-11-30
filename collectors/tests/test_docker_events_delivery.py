import copy
import hashlib
import json
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import MagicMock, Mock
from urllib.error import HTTPError, URLError
from uuid import uuid4


sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "linux02"),
)

from docker_events_delivery import (
    DeliveryClient,
    DeliveryError,
    MAX_RESPONSE_BYTES,
    NoRedirect,
    deliver_pending,
)

from docker_events_queue import DockerEventQueue


BASE_NS = 1796056018000000000


def make_event(marker="first", timestamp=BASE_NS):
    event_id = hashlib.sha256(
        marker.encode("utf-8")
    ).hexdigest()

    return {
        "source": "docker.container",
        "severity": "info",
        "message": "Docker container create",
        "occurred_at": "2026-11-30T16:26:58+00:00",
        "payload": {
            "event_type": "container_lifecycle",
            "service": "docker",
            "action": "create",
            "container_id": "a" * 64,
            "docker_event_id": event_id,
            "docker_log_id": event_id,
            "docker_time_ns": timestamp,
            "synthetic": False,
        },
    }


def confirmation(event):
    saved = copy.deepcopy(event)

    saved["id"] = str(uuid4())
    saved["agent_id"] = str(uuid4())

    return saved


def fake_response(payload=None, status=201, raw=None):
    response = MagicMock()

    response.__enter__.return_value = response
    response.status = status

    response.read.return_value = (
        raw
        if raw is not None
        else json.dumps(payload).encode("utf-8")
    )

    return response


class DockerEventsDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()

        self.addCleanup(self.directory.cleanup)

        self.queue = DockerEventQueue(
            Path(self.directory.name) / "queue.sqlite3"
        )

        self.opener = Mock()

        self.client = DeliveryClient(
            token="test-agent-token",
            ca_file="unused.crt",
            opener=self.opener,
        )

        self.event = make_event()

    def prepare_response(self, event=None, status=201):
        if event is None:
            event = self.event

        saved = confirmation(event)

        self.opener.open.return_value = fake_response(
            saved,
            status=status,
        )

        return saved

    def test_success_201(self):
        saved = self.prepare_response()

        self.assertEqual(
            self.client.send(self.event),
            saved,
        )

        request = self.opener.open.call_args.args[0]

        self.assertEqual(request.get_method(), "POST")

        self.assertEqual(
            request.get_header("Authorization"),
            "Bearer test-agent-token",
        )

        self.assertEqual(
            json.loads(request.data),
            self.event,
        )

    def test_duplicate_confirmation_200(self):
        saved = self.prepare_response(status=200)

        self.assertEqual(
            self.client.send(self.event),
            saved,
        )

    def test_invalid_json(self):
        self.opener.open.return_value = fake_response(
            raw=b"not JSON"
        )

        with self.assertRaises(DeliveryError):
            self.client.send(self.event)

    def test_invalid_confirmation(self):
        variants = []

        for field in ("id", "agent_id", "source"):
            saved = confirmation(self.event)
            saved[field] = "invalid"
            variants.append(saved)

        for field in (
            "docker_event_id",
            "docker_log_id",
            "docker_time_ns",
        ):
            saved = confirmation(self.event)
            saved["payload"][field] = "invalid"
            variants.append(saved)

        for saved in variants:
            with self.subTest(saved=saved):
                self.opener.open.return_value = (
                    fake_response(saved)
                )

                with self.assertRaises(DeliveryError):
                    self.client.send(self.event)

    def test_oversized_response(self):
        self.opener.open.return_value = fake_response(
            raw=b"x" * (MAX_RESPONSE_BYTES + 1)
        )

        with self.assertRaises(DeliveryError):
            self.client.send(self.event)

    def test_http_errors_preserve_event(self):
        self.queue.enqueue(self.event)

        for status in (401, 403, 409, 422, 500, 503):
            with self.subTest(status=status):
                self.opener.open.side_effect = HTTPError(
                    self.client.url,
                    status,
                    "Test error",
                    None,
                    None,
                )

                with self.assertRaises(DeliveryError):
                    deliver_pending(
                        self.queue,
                        self.client,
                    )

                self.assertEqual(
                    self.queue.pending_count(),
                    1,
                )

    def test_network_failure_preserves_event(self):
        self.queue.enqueue(self.event)

        self.opener.open.side_effect = URLError(
            "Network unavailable"
        )

        with self.assertRaises(DeliveryError):
            deliver_pending(self.queue, self.client)

        self.assertEqual(
            self.queue.pending(),
            [self.event],
        )

    def test_plain_http_rejected(self):
        with self.assertRaises(ValueError):
            DeliveryClient(
                token="test-agent-token",
                ca_file="unused.crt",
                url="http://siem.lab.test/ingest/events",
                opener=self.opener,
            )

    def test_redirect_not_allowed(self):
        handler = NoRedirect()

        result = handler.redirect_request(
            None,
            None,
            302,
            "Redirect",
            {},
            "https://another.example/",
        )

        self.assertIsNone(result)

    def test_confirmed_event_acknowledged(self):
        self.queue.enqueue(self.event)
        self.prepare_response()

        self.assertEqual(
            deliver_pending(self.queue, self.client),
            1,
        )

        self.assertEqual(
            self.queue.pending_count(),
            0,
        )

    def test_partial_failure(self):
        second = make_event(
            "second",
            BASE_NS + 1000,
        )

        self.queue.enqueue(self.event)
        self.queue.enqueue(second)

        self.opener.open.side_effect = [
            fake_response(confirmation(self.event)),
            URLError("Connection interrupted"),
        ]

        with self.assertRaises(DeliveryError):
            deliver_pending(self.queue, self.client)

        self.assertEqual(
            self.queue.pending(),
            [second],
        )

    def test_retry_after_lost_response(self):
        self.queue.enqueue(self.event)

        self.opener.open.side_effect = [
            TimeoutError("Response lost"),
            fake_response(
                confirmation(self.event),
                status=200,
            ),
        ]

        with self.assertRaises(DeliveryError):
            deliver_pending(self.queue, self.client)

        self.assertEqual(self.queue.pending_count(), 1)

        self.assertEqual(
            deliver_pending(self.queue, self.client),
            1,
        )

        self.assertEqual(self.queue.pending_count(), 0)

    def test_no_pending_events(self):
        self.assertEqual(
            deliver_pending(self.queue, self.client),
            0,
        )

        self.opener.open.assert_not_called()


if __name__ == "__main__":
    unittest.main()
