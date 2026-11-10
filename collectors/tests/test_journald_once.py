import importlib.util
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError


MODULE_PATH = Path(__file__).resolve().parents[1] / "journald_once.py"
spec = importlib.util.spec_from_file_location(
    "journald_under_test", MODULE_PATH
)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class Response(BytesIO):
    def __init__(self, body, status=201):
        super().__init__(json.dumps(body).encode("utf-8"))
        self.status = status


class CollectorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.local = Path(temporary.name)
        self.cursor_path = self.local / "journald.cursor"
        self.cursor_path.write_text("before\n", encoding="utf-8")
        (self.local / "journald.json").write_text(
            json.dumps({
                "agent_id": "test-agent",
                "token": "test-token-not-a-real-secret",
            }),
            encoding="utf-8",
        )

        for name, value in (
            ("LOCAL_DIR", self.local),
            ("CURSOR_PATH", self.cursor_path),
        ):
            patcher = patch.object(collector, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def record(self, cursor):
        return {
            "MESSAGE": "Temporary collector test",
            "PRIORITY": "6",
            "__REALTIME_TIMESTAMP": "1760000000000000",
            "__CURSOR": cursor,
        }

    def response(self, cursor, agent="test-agent", status=201):
        return Response({
            "id": "test-event",
            "agent_id": agent,
            "severity": "info",
            "payload": {"journal_cursor": cursor},
        }, status=status)

    def run_collection(self, records, responses):
        client = Mock()
        client.open.side_effect = responses
        with (
            patch.object(
                collector, "read_records", return_value=records
            ),
            patch.object(
                collector.ssl, "create_default_context"
            ),
            patch.object(
                collector, "build_opener", return_value=client
            ),
            redirect_stdout(StringIO()),
        ):
            collector.collect()
        return client

    def cursor(self):
        return self.cursor_path.read_text(encoding="utf-8").strip()

    def test_success_saves_cursor(self):
        self.run_collection(
            [self.record("after")],
            [self.response("after")],
        )
        self.assertEqual(self.cursor(), "after")

    def test_duplicate_confirmation_saves_cursor(self):
        self.run_collection(
            [self.record("after")],
            [self.response("after", status=200)],
        )
        self.assertEqual(self.cursor(), "after")

    def test_network_failure_preserves_cursor(self):
        with self.assertRaises(URLError):
            self.run_collection(
                [self.record("after")],
                [URLError("simulated outage")],
            )
        self.assertEqual(self.cursor(), "before")

    def test_unauthorized_preserves_cursor(self):
        with self.assertRaises(HTTPError):
            self.run_collection(
                [self.record("after")],
                [HTTPError(
                    "https://localhost:9443/ingest/events",
                    401, "Unauthorized", {}, None,
                )],
            )
        self.assertEqual(self.cursor(), "before")

    def test_wrong_agent_preserves_cursor(self):
        with self.assertRaises(RuntimeError):
            self.run_collection(
                [self.record("after")],
                [self.response("after", agent="another-agent")],
            )
        self.assertEqual(self.cursor(), "before")

    def test_wrong_response_cursor_preserves_cursor(self):
        with self.assertRaises(RuntimeError):
            self.run_collection(
                [self.record("after")],
                [self.response("different")],
            )
        self.assertEqual(self.cursor(), "before")

    def test_partial_failure_keeps_last_confirmed_cursor(self):
        with self.assertRaises(URLError):
            self.run_collection(
                [self.record("first"), self.record("second")],
                [
                    self.response("first"),
                    URLError("simulated outage"),
                ],
            )
        self.assertEqual(self.cursor(), "first")

    def test_no_records_preserves_cursor(self):
        client = self.run_collection([], [])
        client.open.assert_not_called()
        self.assertEqual(self.cursor(), "before")

    def test_retry_after_lost_response(self):
        record = self.record("after")

        with self.assertRaises(URLError):
            self.run_collection(
                [record],
                [URLError("response lost after server commit")],
            )
        self.assertEqual(self.cursor(), "before")

        client = self.run_collection(
            [record],
            [self.response("after", status=200)],
        )

        request = client.open.call_args.args[0]
        sent = json.loads(request.data)
        self.assertEqual(
            sent["payload"]["journal_cursor"], "after"
        )
        self.assertEqual(self.cursor(), "after")

    def test_training_ssh_normalization(self):
        record = self.record("ssh-test")
        record["PRIORITY"] = "4"
        record["MESSAGE"] = (
            "SIEM_TRAINING Failed password for invalid user "
            "student from 192.0.2.101 port 54321 ssh2"
        )

        event = collector.normalize(record)
        payload = event["payload"]

        self.assertEqual(event["source"], "linux.journald")
        self.assertEqual(event["severity"], "warning")
        self.assertEqual(payload["journal_cursor"], "ssh-test")
        self.assertEqual(
            payload["event_type"], "authentication_failure"
        )
        self.assertEqual(payload["service"], "ssh")
        self.assertEqual(payload["outcome"], "failure")
        self.assertEqual(payload["username"], "student")
        self.assertEqual(payload["src_ip"], "192.0.2.101")
        self.assertEqual(payload["src_port"], 54321)
        self.assertIs(payload["synthetic"], True)

if __name__ == "__main__":
    unittest.main()
