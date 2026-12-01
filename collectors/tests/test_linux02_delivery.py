import hashlib
import io
import json
import ssl
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import Mock, patch
from uuid import uuid4

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "linux02"),
)

import collect_once as nginx

from docker_events_delivery import DeliveryClient, DeliveryError


def make_response(data):
    response = io.BytesIO(json.dumps(data).encode())
    response.status = 201
    return response


class NginxDeliveryTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.state_file = Path(directory.name) / "cursor.json"

        self.cid = "a" * 64
        self.agent_id = str(uuid4())

        self.state = {
            "container_id": self.cid,
            "last_ns": 0,
            "hashes": [],
        }

        self.state_file.write_text(json.dumps(self.state))

        self.line = (
            '2026-01-01T00:00:00.123456789Z '
            '192.0.2.1 - - [01/Jan/2026:00:00:00 +0000] '
            '"GET / HTTP/1.1" 200 1 "-" "-"'
        )

        self.ns = nginx.timestamp_ns(self.line)

        self.digest = hashlib.sha256(
            self.line.encode()
        ).hexdigest()

        self.log_id = nginx.make_docker_log_id(
            self.cid, self.line
        )

        self.saved = {
            "id": str(uuid4()),
            "agent_id": self.agent_id,
            "source": "nginx.access",
            "payload": {
                "docker_log_id": self.log_id,
            },
        }

    def run_collector(self):
        client = Mock()

        client.open.return_value = make_response(
            self.saved
        )

        with (
            patch.object(nginx, "STATE_FILE", self.state_file),
            patch.object(nginx, "container_id", return_value=self.cid),
            patch.object(
                nginx, "read_container_name",
                return_value="portable-nginx-1",
            ),
            patch.object(
                nginx, "read_agent_credentials",
                return_value=("test-token", self.agent_id),
            ),
            patch.object(
                nginx.ssl, "create_default_context",
                return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
            ),
            patch.object(
                nginx, "build_opener", return_value=client
            ),
            patch.object(
                nginx, "read_logs",
                return_value=[(self.ns, self.digest, self.line)],
            ),
        ):
            nginx.main()

        return client

    def test_valid_acknowledgement(self):
        client = self.run_collector()

        state = json.loads(self.state_file.read_text())

        self.assertEqual(state["last_ns"], self.ns)
        self.assertEqual(state["hashes"], [self.digest])

        request = client.open.call_args.args[0]
        body = json.loads(request.data)

        self.assertEqual(
            body["payload"]["container_name"],
            "portable-nginx-1",
        )

    def test_wrong_agent_preserves_cursor(self):
        self.saved["agent_id"] = str(uuid4())

        with self.assertRaisesRegex(
            RuntimeError, "SIEM response mismatch"
        ):
            self.run_collector()

        self.assertEqual(
            json.loads(self.state_file.read_text()),
            self.state,
        )

    def test_wrong_log_id_preserves_cursor(self):
        self.saved["payload"]["docker_log_id"] = "b" * 64

        with self.assertRaisesRegex(
            RuntimeError, "SIEM response mismatch"
        ):
            self.run_collector()

        self.assertEqual(
            json.loads(self.state_file.read_text()),
            self.state,
        )

    def test_container_name_discovered(self):
        with patch.object(nginx.subprocess, "run") as run:
            run.return_value.stdout = "/portable-nginx-1\n"

            self.assertEqual(
                nginx.read_container_name(self.cid),
                "portable-nginx-1",
            )

    def test_multiple_containers_rejected(self):
        with patch.object(nginx.subprocess, "run") as run:
            run.return_value.stdout = (
                "a" * 64 + "\n" + "b" * 64
            )

            with self.assertRaises(RuntimeError):
                nginx.container_id()


class DockerAgentIdentityTests(unittest.TestCase):

    def setUp(self):
        self.agent_id = str(uuid4())

        self.event = {
            "source": "docker.container",
            "payload": {
                "docker_event_id": "a" * 64,
                "docker_log_id": "b" * 64,
                "docker_time_ns": 123456789,
            },
        }

        self.saved = {
            "id": str(uuid4()),
            "agent_id": self.agent_id,
            "source": self.event["source"],
            "payload": dict(self.event["payload"]),
        }

    def send(self):
        opener = Mock()

        opener.open.return_value = make_response(
            self.saved
        )

        client = DeliveryClient(
            token="test-token",
            ca_file="unused.crt",
            url="https://example.test/ingest/events",
            opener=opener,
            expected_agent_id=self.agent_id,
        )

        client.send(self.event)

    def test_expected_agent_accepted(self):
        self.send()

    def test_wrong_agent_rejected(self):
        self.saved["agent_id"] = str(uuid4())

        with self.assertRaises(DeliveryError):
            self.send()


if __name__ == "__main__":
    unittest.main()
