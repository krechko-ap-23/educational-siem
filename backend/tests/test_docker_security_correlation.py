import unittest

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.database import SessionLocal
from app.models import Agent, Server, Event, Alert
from app.docker_security_correlate import detect

from app.docker_detection import (
    CREATED_RULE,
    DESTROYED_RULE,
    ABNORMAL_EXIT_RULE,
    RESTART_BURST_RULE,
)


class DockerSecurityCorrelationTests(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)
        self.addCleanup(self.db.rollback)

        database = self.db.scalar(
            text("SELECT current_database()")
        )

        if database != "siem_windows_test":
            raise RuntimeError(
                "Tests require siem_windows_test"
            )

        self.servers = [
            Server(hostname="docker-test-" + uuid4().hex)
            for _ in range(2)
        ]

        self.db.add_all(self.servers)
        self.db.flush()

        self.agents = [
            Agent(
                server_id=self.servers[index].id,
                name="docker-test-" + uuid4().hex,
            )
            for index in (0, 1, 0)
        ]

        self.db.add_all(self.agents)
        self.db.flush()

        self.start = datetime(
            2026, 1, 1, tzinfo=timezone.utc
        )

        self.base_ns = (
            int(self.start.timestamp())
            * 1_000_000_000
        )

    def add_event(
        self,
        offset=0,
        action="restart",
        agent=0,
        received_offset=None,
        identity=None,
        **changes,
    ):
        if identity is None:
            identity = uuid4().hex + uuid4().hex

        if received_offset is None:
            received_offset = offset

        payload = {
            "service": "docker",
            "event_type": "container_lifecycle",
            "synthetic": False,
            "action": action,
            "container_id": "a" * 64,
            "container_name": "docker-test",
            "image": "nginx:stable-alpine",
            "exit_code": None,
            "docker_event_id": identity,
            "docker_log_id": identity,
            "docker_time_ns": (
                self.base_ns
                + offset * 1_000_000_000
            ),
        }

        payload.update(changes)

        event = Event(
            agent_id=self.agents[agent].id,
            source="docker.container",
            severity="info",
            message="Docker integration test",
            occurred_at=self.start + timedelta(
                seconds=offset
            ),
            received_at=self.start + timedelta(
                seconds=received_offset
            ),
            payload=payload,
        )

        self.db.add(event)
        self.db.flush()

        return event

    def run_detection(
        self,
        apply=True,
        since=None,
        server=0,
    ):
        return detect(
            self.db,
            since=since,
            apply=apply,
            server_id=self.servers[server].id,
        )

    def alerts(self, server=0):
        return list(self.db.scalars(
            select(Alert).where(
                Alert.server_id
                == self.servers[server].id
            )
        ))

    def burst(self, offsets=(0, 10, 20)):
        return [
            self.add_event(offset)
            for offset in offsets
        ]

    def test_all_four_rules(self):
        self.add_event(0, action="create")
        self.add_event(1, action="destroy")
        self.add_event(2, action="die", exit_code=7)

        evidence = self.burst((10, 20, 30))

        counters, created, updated = (
            self.run_detection()
        )

        self.assertEqual(created, 4)
        self.assertEqual(updated, 0)

        self.assertEqual(dict(counters), {
            CREATED_RULE: 1,
            DESTROYED_RULE: 1,
            ABNORMAL_EXIT_RULE: 1,
            RESTART_BURST_RULE: 1,
        })

        alerts = self.alerts()
        self.assertEqual(len(alerts), 4)

        restart = next(
            alert for alert in alerts
            if alert.rule_id == RESTART_BURST_RULE
        )

        self.assertEqual(restart.event_count, 3)

        self.assertEqual(
            restart.evidence_ids,
            [str(event.id) for event in evidence],
        )

        self.assertIsNone(restart.src_ip)
        self.assertFalse(restart.synthetic)

    def test_dry_run(self):
        self.burst()

        counters, created, updated = (
            self.run_detection(apply=False)
        )

        self.assertEqual(
            counters[RESTART_BURST_RULE],
            1,
        )

        self.assertEqual(created, 0)
        self.assertEqual(updated, 0)
        self.assertEqual(self.alerts(), [])

    def test_repeated_detection(self):
        self.burst()
        self.add_event(40, action="create")

        self.assertEqual(
            self.run_detection()[1], 2
        )

        self.assertEqual(
            self.run_detection()[1], 0
        )

        self.assertEqual(len(self.alerts()), 2)

    def test_independent_series(self):
        self.burst((0, 10, 20))
        self.burst((600, 610, 620))

        self.assertEqual(
            self.run_detection()[1], 2
        )

        self.assertEqual(len(self.alerts()), 2)

    def test_exact_boundary(self):
        self.burst((0, 150, 300))

        self.assertEqual(
            self.run_detection()[1], 1
        )

    def test_outside_window(self):
        self.burst((0, 150, 301))

        self.assertEqual(
            self.run_detection()[1], 0
        )

    def test_server_isolation(self):
        self.add_event(0)
        self.add_event(10)
        self.add_event(20, agent=1)

        self.assertEqual(
            self.run_detection(server=0)[1], 0
        )

        self.assertEqual(
            self.run_detection(server=1)[1], 0
        )

    def test_container_isolation(self):
        self.add_event(0)
        self.add_event(10)

        self.add_event(
            20,
            container_id="b" * 64,
        )

        self.assertEqual(
            self.run_detection()[1], 0
        )

    def test_multiple_agents_same_server(self):
        self.add_event(0, agent=0)
        self.add_event(10, agent=2)
        self.add_event(20, agent=2)

        self.assertEqual(
            self.run_detection()[1], 1
        )

    def test_duplicate_across_agents(self):
        identity = uuid4().hex + uuid4().hex

        self.add_event(
            0,
            identity=identity,
        )

        self.add_event(
            0,
            agent=2,
            identity=identity,
            received_offset=1,
        )

        self.add_event(10)

        self.assertEqual(
            self.run_detection()[1], 0
        )

        self.add_event(20)

        self.assertEqual(
            self.run_detection()[1], 1
        )

        self.assertEqual(
            self.alerts()[0].event_count,
            3,
        )

    def test_database_duplicate_protection(self):
        identity = uuid4().hex + uuid4().hex

        self.add_event(
            action="create",
            identity=identity,
        )

        with self.assertRaises(IntegrityError):
            with self.db.begin_nested():
                self.add_event(
                    action="create",
                    identity=identity,
                )

        self.assertEqual(
            self.run_detection()[1], 1
        )

    def test_recent_delivery_of_old_event(self):
        self.add_event(
            0,
            action="die",
            exit_code=7,
            received_offset=600,
        )

        since = self.start + timedelta(
            seconds=500
        )

        self.assertEqual(
            self.run_detection(since=since)[1],
            1,
        )

    def test_since_filter(self):
        self.add_event(0, action="create")
        self.add_event(200, action="destroy")

        since = self.start + timedelta(
            seconds=100
        )

        self.assertEqual(
            self.run_detection(since=since)[1],
            1,
        )

        self.assertEqual(
            self.alerts()[0].rule_id,
            DESTROYED_RULE,
        )

    def test_late_event_overlap(self):
        self.burst((10, 20, 30))

        self.assertEqual(
            self.run_detection()[1], 1
        )

        self.add_event(
            0,
            received_offset=50,
        )

        since = self.start + timedelta(
            seconds=40
        )

        self.assertEqual(
            self.run_detection(since=since)[1],
            0,
        )

        self.assertEqual(len(self.alerts()), 1)

    def test_invalid_events(self):
        self.add_event(
            action="create",
            synthetic=True,
        )

        self.add_event(
            action="create",
            event_type="container_log",
        )

        self.add_event(
            action="create",
            container_id="invalid",
        )

        self.add_event(
            action="die",
            exit_code=0,
        )

        self.add_event(
            action="die",
            exit_code=137,
        )

        self.add_event(
            action="die",
            exit_code=143,
        )

        self.assertEqual(
            self.run_detection()[1], 0
        )

        self.assertEqual(self.alerts(), [])

    def test_distinct_signatures_same_timestamp(self):
        self.add_event(
            0,
            action="die",
            exit_code=7,
        )

        self.add_event(
            0,
            action="die",
            exit_code=9,
        )

        self.assertEqual(
            self.run_detection()[1], 2
        )

        self.assertEqual(
            len({
                alert.subject_key
                for alert in self.alerts()
            }),
            2,
        )


if __name__ == "__main__":
    unittest.main()
