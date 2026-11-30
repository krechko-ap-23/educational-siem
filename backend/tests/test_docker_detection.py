import unittest

from app.docker_detection import (
    CREATED_RULE,
    DESTROYED_RULE,
    ABNORMAL_EXIT_RULE,
    RESTART_BURST_RULE,
    classify_docker_event,
)


SOURCE = "docker.container"


def make_payload(action="create", **changes):
    payload = {
        "event_type": "container_lifecycle",
        "service": "docker",
        "action": action,
        "container_id": "a" * 64,
        "container_name": "siem-test-container",
        "image": "nginx:stable-alpine",
        "docker_event_id": "b" * 64,
        "docker_log_id": "b" * 64,
        "docker_time_ns": 1796056018000000000,
        "exit_code": None,
        "synthetic": False,
    }

    payload.update(changes)

    return payload


class DockerDetectionTests(unittest.TestCase):
    def test_create(self):
        self.assertEqual(
            classify_docker_event(
                SOURCE,
                make_payload("create"),
            ),
            CREATED_RULE,
        )

    def test_destroy(self):
        self.assertEqual(
            classify_docker_event(
                SOURCE,
                make_payload("destroy"),
            ),
            DESTROYED_RULE,
        )

    def test_oom(self):
        self.assertEqual(
            classify_docker_event(
                SOURCE,
                make_payload("oom"),
            ),
            ABNORMAL_EXIT_RULE,
        )

    def test_abnormal_exit(self):
        for code in (1, 2, 7, 126, 127, 139, 255):
            with self.subTest(code=code):
                self.assertEqual(
                    classify_docker_event(
                        SOURCE,
                        make_payload(
                            "die",
                            exit_code=code,
                        ),
                    ),
                    ABNORMAL_EXIT_RULE,
                )

    def test_normal_or_signal_exit(self):
        for code in (0, 137, 143):
            with self.subTest(code=code):
                self.assertIsNone(
                    classify_docker_event(
                        SOURCE,
                        make_payload(
                            "die",
                            exit_code=code,
                        ),
                    )
                )

    def test_invalid_exit_code(self):
        for code in (
            None, -1, 256, True, "7", 7.0
        ):
            with self.subTest(code=code):
                self.assertIsNone(
                    classify_docker_event(
                        SOURCE,
                        make_payload(
                            "die",
                            exit_code=code,
                        ),
                    )
                )

    def test_restart_candidate(self):
        self.assertEqual(
            classify_docker_event(
                SOURCE,
                make_payload("restart"),
            ),
            RESTART_BURST_RULE,
        )

    def test_other_actions(self):
        for action in (
            "start", "stop", "kill", "attach",
            "", None, [],
        ):
            with self.subTest(action=action):
                self.assertIsNone(
                    classify_docker_event(
                        SOURCE,
                        make_payload(action),
                    )
                )

    def test_synthetic_excluded(self):
        for value in (True, None, "false", 0):
            with self.subTest(value=value):
                self.assertIsNone(
                    classify_docker_event(
                        SOURCE,
                        make_payload(
                            synthetic=value
                        ),
                    )
                )

        payload = make_payload()
        del payload["synthetic"]

        self.assertIsNone(
            classify_docker_event(SOURCE, payload)
        )

    def test_wrong_source_type_service(self):
        self.assertIsNone(
            classify_docker_event(
                "nginx.access",
                make_payload(),
            )
        )

        self.assertIsNone(
            classify_docker_event(
                SOURCE,
                make_payload(event_type="unknown"),
            )
        )

        self.assertIsNone(
            classify_docker_event(
                SOURCE,
                make_payload(service="nginx"),
            )
        )

    def test_invalid_payload(self):
        for payload in (None, "", [], {}):
            with self.subTest(payload=payload):
                self.assertIsNone(
                    classify_docker_event(
                        SOURCE,
                        payload,
                    )
                )

    def test_invalid_identifiers(self):
        for changes in (
            {"container_id": None},
            {"container_id": "short"},
            {"container_id": "z" * 64},
            {"docker_event_id": None},
            {"docker_event_id": "short"},
            {"docker_log_id": "c" * 64},
        ):
            with self.subTest(changes=changes):
                self.assertIsNone(
                    classify_docker_event(
                        SOURCE,
                        make_payload(**changes),
                    )
                )

    def test_invalid_timestamp(self):
        for value in (
            None, 0, -1, True, "123", 1.5, 2**63
        ):
            with self.subTest(value=value):
                self.assertIsNone(
                    classify_docker_event(
                        SOURCE,
                        make_payload(
                            docker_time_ns=value
                        ),
                    )
                )

    def test_nginx_container_log_excluded(self):
        self.assertIsNone(
            classify_docker_event(
                SOURCE,
                {
                    "event_type": "container_log",
                    "service": "nginx",
                    "synthetic": False,
                },
            )
        )

    def test_missing_container_name_allowed(self):
        payload = make_payload()

        del payload["container_name"]

        self.assertEqual(
            classify_docker_event(
                SOURCE,
                payload,
            ),
            CREATED_RULE,
        )


if __name__ == "__main__":
    unittest.main()
