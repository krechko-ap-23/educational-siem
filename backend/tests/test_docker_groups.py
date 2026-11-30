import copy
import hashlib
import unittest

from datetime import timedelta
from types import SimpleNamespace

from app.docker_detection import (
    CREATED_RULE,
    DESTROYED_RULE,
    ABNORMAL_EXIT_RULE,
    RESTART_BURST_RULE,
)

from app.docker_groups import (
    EPOCH,
    find_docker_groups,
)


BASE_NS = 1796056018000000000


def make_event(
    marker,
    seconds=0,
    action="restart",
    server="server-1",
    container="a" * 64,
    agent="agent-1",
    exit_code=None,
):
    ns = BASE_NS + seconds * 1_000_000_000

    occurred = EPOCH + timedelta(
        microseconds=ns // 1000
    )

    event_id = hashlib.sha256(
        marker.encode("utf-8")
    ).hexdigest()

    event = SimpleNamespace(
        id=marker,
        agent_id=agent,
        source="docker.container",
        occurred_at=occurred,
        received_at=occurred + timedelta(seconds=1),
        payload={
            "event_type": "container_lifecycle",
            "service": "docker",
            "action": action,
            "container_id": container,
            "container_name": "same-container-name",
            "docker_event_id": event_id,
            "docker_log_id": event_id,
            "docker_time_ns": ns,
            "exit_code": exit_code,
            "synthetic": False,
        },
    )

    return event, server


class DockerGroupTests(unittest.TestCase):
    def test_signatures(self):
        rows = [
            make_event("a", action="create"),
            make_event("b", action="destroy"),
            make_event(
                "c",
                action="die",
                exit_code=7,
            ),
            make_event("d", action="oom"),
        ]

        groups = find_docker_groups(rows)

        self.assertEqual(len(groups), 4)

        self.assertEqual(
            {group.rule_id for group in groups},
            {
                CREATED_RULE,
                DESTROYED_RULE,
                ABNORMAL_EXIT_RULE,
            },
        )

        self.assertTrue(
            all(
                group.event_count == 1
                for group in groups
            )
        )

    def test_threshold(self):
        rows = [
            make_event("a", 0),
            make_event("b", 100),
            make_event("c", 200),
        ]

        groups = find_docker_groups(rows)

        self.assertEqual(len(groups), 1)
        self.assertEqual(
            groups[0].rule_id,
            RESTART_BURST_RULE,
        )
        self.assertEqual(
            groups[0].evidence_ids,
            ("a", "b", "c"),
        )

    def test_two_restarts(self):
        self.assertEqual(
            find_docker_groups([
                make_event("a", 0),
                make_event("b", 100),
            ]),
            [],
        )

    def test_exact_boundary(self):
        groups = find_docker_groups([
            make_event("a", 0),
            make_event("b", 150),
            make_event("c", 300),
        ])

        self.assertEqual(len(groups), 1)

    def test_outside_window(self):
        self.assertEqual(
            find_docker_groups([
                make_event("a", 0),
                make_event("b", 150),
                make_event("c", 301),
            ]),
            [],
        )

    def test_continuing_series(self):
        groups = find_docker_groups([
            make_event(str(i), i * 120)
            for i in range(6)
        ])

        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].event_count, 6)

    def test_independent_series(self):
        groups = find_docker_groups([
            make_event(str(i), seconds)
            for i, seconds in enumerate(
                [0, 10, 20, 600, 610, 620]
            )
        ])

        self.assertEqual(len(groups), 2)

        self.assertEqual(
            [group.event_count for group in groups],
            [3, 3],
        )

    def test_server_isolation(self):
        rows = [
            make_event("a", 0, server="server-1"),
            make_event("b", 10, server="server-1"),
            make_event("c", 20, server="server-2"),
        ]

        self.assertEqual(
            find_docker_groups(rows),
            [],
        )

    def test_container_isolation(self):
        rows = [
            make_event("a", 0, container="a" * 64),
            make_event("b", 10, container="a" * 64),
            make_event("c", 20, container="b" * 64),
        ]

        self.assertEqual(
            find_docker_groups(rows),
            [],
        )

    def test_same_container_different_agents(self):
        rows = [
            make_event("a", 0, agent="agent-1"),
            make_event("b", 10, agent="agent-2"),
            make_event("c", 20, agent="agent-2"),
        ]

        groups = find_docker_groups(rows)

        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].event_count, 3)

    def test_duplicate_event(self):
        first = make_event("a", 0)

        duplicate = copy.deepcopy(first)
        duplicate[0].id = "duplicate"
        duplicate[0].agent_id = "agent-2"

        duplicate[0].received_at += timedelta(
            seconds=1
        )

        rows = [
            first,
            duplicate,
            make_event("b", 10),
        ]

        self.assertEqual(
            find_docker_groups(rows),
            [],
        )

    def test_input_order(self):
        rows = [
            make_event("a", 0),
            make_event("b", 100),
            make_event("c", 200),
        ]

        self.assertEqual(
            find_docker_groups(rows),
            find_docker_groups(list(reversed(rows))),
        )

    def test_timestamp_mismatch(self):
        row = make_event("a", action="create")

        row[0].occurred_at += timedelta(seconds=1)

        self.assertEqual(
            find_docker_groups([row]),
            [],
        )

    def test_synthetic_excluded(self):
        row = make_event("a", action="create")

        row[0].payload["synthetic"] = True

        self.assertEqual(
            find_docker_groups([row]),
            [],
        )

    def test_same_event_id_on_different_servers(self):
        rows = [
            make_event(
                "a",
                action="create",
                server="server-1",
            ),
            make_event(
                "a",
                action="create",
                server="server-2",
            ),
        ]

        self.assertEqual(
            len(find_docker_groups(rows)),
            2,
        )


if __name__ == "__main__":
    unittest.main()
