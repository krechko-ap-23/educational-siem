import io
import json
import subprocess
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import Mock, patch


sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "linux02"),
)

from docker_events_capture import (
    build_command,
    capture_once,
)

from docker_events_normalizer import SUPPORTED_ACTIONS
from docker_events_queue import DockerEventQueue


BASE_NS = 1796056018000000000


def make_record(action="create", timestamp=BASE_NS):
    return {
        "Type": "container",
        "Action": action,
        "Actor": {
            "ID": "a" * 64,
            "Attributes": {
                "name": "siem-test-container",
                "image": "nginx:stable-alpine",
                "exitCode": "7",
            },
        },
        "timeNano": timestamp,
    }


def fake_process(lines, return_code=0):
    process = Mock()

    process.stdout = io.StringIO(
        "\n".join(lines)
    )

    process.wait.return_value = return_code
    process.poll.return_value = return_code

    return process


class DockerEventsCaptureTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()

        self.addCleanup(self.directory.cleanup)

        self.queue = DockerEventQueue(
            Path(self.directory.name) / "queue.sqlite3"
        )

        self.queue.initialize_cursor(BASE_NS - 1)

    def test_command(self):
        command = build_command(BASE_NS)

        self.assertEqual(
            command[:4],
            [
                "docker",
                "events",
                "--since",
                str(BASE_NS // 1_000_000_000 - 2),
            ],
        )

        self.assertIn("type=container", command)

        for action in SUPPORTED_ACTIONS:
            self.assertIn(
                f"event={action}",
                command,
            )

        self.assertIn("{{json .}}", command)

    def test_initial_cursor(self):
        queue = DockerEventQueue(
            Path(self.directory.name) / "new.sqlite3"
        )

        process = fake_process([])

        with patch(
            "docker_events_capture.time.time_ns",
            return_value=BASE_NS,
        ):
            capture_once(
                queue,
                popen=Mock(return_value=process),
            )

        self.assertEqual(queue.cursor(), BASE_NS)

    def test_event_saved(self):
        process = fake_process([
            json.dumps(make_record()),
        ])

        count = capture_once(
            self.queue,
            popen=Mock(return_value=process),
        )

        self.assertEqual(count, 1)
        self.assertEqual(self.queue.pending_count(), 1)
        self.assertEqual(self.queue.cursor(), BASE_NS)

        event = self.queue.pending()[0]

        self.assertEqual(
            event["payload"]["action"],
            "create",
        )

    def test_duplicate_replay(self):
        line = json.dumps(make_record())

        first = fake_process([line])
        second = fake_process([line])

        self.assertEqual(
            capture_once(
                self.queue,
                popen=Mock(return_value=first),
            ),
            1,
        )

        self.assertEqual(
            capture_once(
                self.queue,
                popen=Mock(return_value=second),
            ),
            0,
        )

        self.assertEqual(self.queue.pending_count(), 1)

    def test_invalid_records(self):
        process = fake_process([
            "invalid JSON",
            "[]",
            json.dumps({"Action": []}),
            json.dumps(make_record("attach")),
            json.dumps(make_record("start")),
        ])

        with self.assertLogs(
            "docker_events_capture",
            level="WARNING",
        ):
            count = capture_once(
                self.queue,
                popen=Mock(return_value=process),
            )

        self.assertEqual(count, 1)
        self.assertEqual(self.queue.pending_count(), 1)

    def test_docker_failure_preserves_events(self):
        process = fake_process(
            [json.dumps(make_record())],
            return_code=1,
        )

        with self.assertRaises(
            subprocess.CalledProcessError
        ):
            capture_once(
                self.queue,
                popen=Mock(return_value=process),
            )

        self.assertEqual(self.queue.pending_count(), 1)
        self.assertEqual(self.queue.cursor(), BASE_NS)

    def test_reconnect_uses_saved_cursor(self):
        timestamp = BASE_NS + 10_000_000_000

        first = fake_process([
            json.dumps(
                make_record("start", timestamp)
            ),
        ])

        capture_once(
            self.queue,
            popen=Mock(return_value=first),
        )

        second = Mock(
            return_value=fake_process([])
        )

        capture_once(
            self.queue,
            popen=second,
        )

        command = second.call_args.args[0]

        self.assertEqual(
            command,
            build_command(timestamp),
        )

    def test_storage_failure_terminates_process(self):
        process = fake_process([
            json.dumps(make_record()),
        ])

        process.poll.return_value = None

        with patch.object(
            self.queue,
            "enqueue",
            side_effect=RuntimeError(
                "Storage failure"
            ),
        ):
            with self.assertRaises(RuntimeError):
                capture_once(
                    self.queue,
                    popen=Mock(return_value=process),
                )

        process.terminate.assert_called_once()

        self.assertEqual(self.queue.pending_count(), 0)
        self.assertEqual(self.queue.cursor(), BASE_NS - 1)


if __name__ == "__main__":
    unittest.main()
