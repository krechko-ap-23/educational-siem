import json
import sys
import unittest

from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "linux02"),
)

from docker_events_normalizer import normalize_docker_event


class DockerEventsNormalizerTests(unittest.TestCase):

    def record(self, action="create", **changes):
        record = {
            "Type": "container",
            "Action": action,
            "Actor": {
                "ID": "a" * 64,
                "Attributes": {
                    "name": "test-container",
                    "image": "nginx:stable-alpine",
                    "exitCode": "7",
                },
            },
            "timeNano": 1796056018777010026,
        }

        record.update(changes)

        return record

    def test_supported_actions(self):
        for action in (
            "create", "start", "stop", "die",
            "destroy", "restart", "kill", "oom",
        ):
            with self.subTest(action=action):
                event = normalize_docker_event(
                    self.record(action)
                )

                self.assertEqual(
                    event["payload"]["action"],
                    action,
                )

    def test_source_and_type(self):
        event = normalize_docker_event(self.record())

        self.assertEqual(
            event["source"], "docker.container"
        )

        self.assertEqual(
            event["payload"]["event_type"],
            "container_lifecycle",
        )

    def test_nonzero_exit(self):
        event = normalize_docker_event(
            self.record("die")
        )

        self.assertEqual(event["payload"]["exit_code"], 7)
        self.assertEqual(event["severity"], "warning")

    def test_normal_exit(self):
        for code in ("0", "137", "143"):
            with self.subTest(code=code):
                record = self.record("die")
                record["Actor"]["Attributes"]["exitCode"] = code

                event = normalize_docker_event(record)

                self.assertEqual(
                    event["severity"], "info"
                )

    def test_oom(self):
        event = normalize_docker_event(
            self.record("oom")
        )

        self.assertEqual(event["severity"], "error")

    def test_unsupported_action(self):
        self.assertIsNone(
            normalize_docker_event(
                self.record("attach")
            )
        )

    def test_wrong_object_type(self):
        self.assertIsNone(
            normalize_docker_event(
                self.record(Type="network")
            )
        )

    def test_invalid_container_id(self):
        record = self.record()
        record["Actor"]["ID"] = "invalid"

        self.assertIsNone(
            normalize_docker_event(record)
        )

    def test_invalid_timestamp(self):
        for timestamp in (None, 0, -1, True, "invalid"):
            with self.subTest(timestamp=timestamp):
                self.assertIsNone(
                    normalize_docker_event(
                        self.record(timeNano=timestamp)
                    )
                )

    def test_timestamp_precision(self):
        event = normalize_docker_event(self.record())

        self.assertEqual(
            event["payload"]["docker_time_ns"],
            1796056018777010026,
        )

    def test_stable_identity(self):
        first = normalize_docker_event(self.record())
        second = normalize_docker_event(self.record())

        self.assertEqual(
            first["payload"]["docker_log_id"],
            second["payload"]["docker_log_id"],
        )

        self.assertEqual(
            len(first["payload"]["docker_log_id"]),
            64,
        )

    def test_distinct_events(self):
        first = normalize_docker_event(self.record())

        second = normalize_docker_event(
            self.record("destroy")
        )

        self.assertNotEqual(
            first["payload"]["docker_event_id"],
            second["payload"]["docker_event_id"],
        )

    def test_sensitive_attributes_excluded(self):
        record = self.record()

        record["Actor"]["Attributes"]["secret_label"] = (
            "SIEM_DOCKER_SECRET_TEST"
        )

        event = normalize_docker_event(record)

        self.assertNotIn(
            "SIEM_DOCKER_SECRET_TEST",
            json.dumps(event),
        )

    def test_real_event_flag(self):
        event = normalize_docker_event(self.record())

        self.assertIs(
            event["payload"]["synthetic"], False
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
