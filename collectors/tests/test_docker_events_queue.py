import copy
import hashlib
import sys
import tempfile
import unittest

from pathlib import Path


sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "linux02"),
)

from docker_events_queue import (
    DockerEventQueue,
    RETENTION_NS,
)


BASE_NS = 1796056018000000000


def make_event(marker="first", timestamp_ns=BASE_NS):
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
            "docker_time_ns": timestamp_ns,
            "synthetic": False,
        },
    }


class DockerEventQueueTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()

        self.addCleanup(self.directory.cleanup)

        self.path = (
            Path(self.directory.name) / "queue.sqlite3"
        )

        self.queue = DockerEventQueue(self.path)

    def test_empty_queue(self):
        self.assertEqual(self.queue.cursor(), 0)
        self.assertEqual(self.queue.pending_count(), 0)
        self.assertEqual(self.queue.pending(), [])

    def test_enqueue(self):
        event = make_event()

        self.assertTrue(self.queue.enqueue(event))

        self.assertEqual(self.queue.pending(), [event])
        self.assertEqual(self.queue.cursor(), BASE_NS)

    def test_duplicate_event(self):
        event = make_event()

        self.assertTrue(self.queue.enqueue(event))
        self.assertFalse(self.queue.enqueue(event))

        self.assertEqual(self.queue.pending_count(), 1)

    def test_acknowledgement(self):
        event = make_event()
        event_id = event["payload"]["docker_event_id"]

        self.queue.enqueue(event)

        self.assertTrue(
            self.queue.acknowledge(event_id)
        )

        self.assertEqual(self.queue.pending_count(), 0)

        self.assertFalse(self.queue.enqueue(event))
        self.assertEqual(self.queue.pending_count(), 0)

    def test_persistence_after_restart(self):
        event = make_event()

        self.queue.enqueue(event)

        reopened = DockerEventQueue(self.path)

        self.assertEqual(reopened.pending(), [event])
        self.assertEqual(reopened.cursor(), BASE_NS)

    def test_cursor_never_moves_backwards(self):
        self.queue.enqueue(
            make_event("new", BASE_NS + 1000)
        )

        self.queue.enqueue(
            make_event("old", BASE_NS)
        )

        self.assertEqual(
            self.queue.cursor(),
            BASE_NS + 1000,
        )

        self.assertEqual(self.queue.pending_count(), 2)

    def test_initialize_cursor(self):
        self.queue.initialize_cursor(BASE_NS)

        self.queue.initialize_cursor(BASE_NS + 1000)

        self.assertEqual(self.queue.cursor(), BASE_NS)

    def test_same_timestamp_different_events(self):
        self.queue.enqueue(make_event("first"))
        self.queue.enqueue(make_event("second"))

        self.assertEqual(self.queue.pending_count(), 2)

    def test_network_failure_preserves_event(self):
        event = make_event()

        self.queue.enqueue(event)

        # Delivery attempt without acknowledgement.
        self.assertEqual(self.queue.pending(), [event])

        reopened = DockerEventQueue(self.path)

        self.assertEqual(reopened.pending(), [event])

    def test_collision_preserves_original(self):
        event = make_event()

        self.queue.enqueue(event)

        changed = copy.deepcopy(event)
        changed["message"] = "Different message"

        with self.assertRaises(ValueError):
            self.queue.enqueue(changed)

        self.assertEqual(self.queue.pending(), [event])

    def test_invalid_timestamp(self):
        event = make_event(timestamp_ns=-1)

        with self.assertRaises(ValueError):
            self.queue.enqueue(event)

        self.assertEqual(self.queue.cursor(), 0)
        self.assertEqual(self.queue.pending_count(), 0)

    def test_invalid_identity(self):
        event = make_event()
        event["payload"]["docker_log_id"] = "invalid"

        with self.assertRaises(ValueError):
            self.queue.enqueue(event)

        self.assertEqual(self.queue.pending_count(), 0)

    def test_prune_preserves_pending(self):
        delivered = make_event("delivered")
        pending = make_event("pending")

        self.queue.enqueue(delivered)
        self.queue.enqueue(pending)

        self.queue.acknowledge(
            delivered["payload"]["docker_event_id"]
        )

        latest = make_event(
            "latest",
            BASE_NS + RETENTION_NS + 1,
        )

        self.queue.enqueue(latest)

        self.assertEqual(self.queue.prune(), 1)

        self.assertEqual(
            self.queue.pending(),
            [pending, latest],
        )

    def test_prune_preserves_recent_delivered(self):
        event = make_event()

        self.queue.enqueue(event)

        self.queue.acknowledge(
            event["payload"]["docker_event_id"]
        )

        self.assertEqual(self.queue.prune(), 0)
        self.assertFalse(self.queue.enqueue(event))

    def test_private_database_permissions(self):
        self.assertEqual(
            self.path.stat().st_mode & 0o777,
            0o600,
        )


if __name__ == "__main__":
    unittest.main()
