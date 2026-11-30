import unittest

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.database import SessionLocal
from app.models import Agent, Server, Event, Alert
from app.nginx_security_correlate import detect

from app.nginx_detection import (
    NGINX_ACCESS_DENIED,
    NGINX_SERVER_ERRORS,
    NGINX_WEB_SCAN,
    NGINX_SUSPICIOUS,
)


class NginxSecurityCorrelationTests(unittest.TestCase):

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
            Server(hostname="nginx-test-" + uuid4().hex)
            for _ in range(2)
        ]

        self.db.add_all(self.servers)
        self.db.flush()

        self.agents = [
            Agent(
                server_id=server.id,
                name=f"nginx-agent-{i}",
            )
            for i, server in enumerate(self.servers)
        ]

        self.db.add_all(self.agents)
        self.db.flush()

        self.start = datetime(
            2026, 1, 1, tzinfo=timezone.utc
        )

    def add_event(
        self,
        offset=0,
        agent=0,
        received_offset=None,
        **changes,
    ):
        payload = {
            "service": "nginx",
            "event_type": "http_request",
            "synthetic": False,
            "src_ip": "192.168.56.105",
            "status_code": 403,
            "http_method": "GET",
            "url_path": "/private",
            "container_name": "nginx-test",
            "docker_log_id": uuid4().hex + uuid4().hex,
        }

        payload.update(changes)

        if received_offset is None:
            received_offset = offset

        event = Event(
            agent_id=self.agents[agent].id,
            source="nginx.access",
            severity="info",
            message="Nginx integration test",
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

    def run_detection(self, apply=True, since=None):
        return detect(
            self.db,
            since=since,
            apply=apply,
            server_id=self.servers[0].id,
        )

    def alerts(self):
        return list(self.db.scalars(
            select(Alert).where(
                Alert.server_id == self.servers[0].id
            )
        ))

    def burst(self):
        return [
            self.add_event(i * 10)
            for i in range(5)
        ]

    def test_all_four_rules(self):
        for i in range(5):
            self.add_event(
                i,
                url_path=f"/private-{i}",
            )

            self.add_event(
                i + 10,
                status_code=500,
            )

        self.add_event(
            30,
            status_code=404,
            url_path="/.env",
        )

        counters, created, updated = self.run_detection()

        self.assertEqual(created, 4)
        self.assertEqual(updated, 0)

        self.assertEqual(set(counters), {
            NGINX_ACCESS_DENIED,
            NGINX_SERVER_ERRORS,
            NGINX_WEB_SCAN,
            NGINX_SUSPICIOUS,
        })

    def test_dry_run(self):
        self.burst()

        self.assertEqual(
            self.run_detection(apply=False)[1], 0
        )

        self.assertEqual(self.alerts(), [])

    def test_repeated_detection(self):
        self.burst()

        self.assertEqual(self.run_detection()[1], 1)
        self.assertEqual(self.run_detection()[1], 0)
        self.assertEqual(len(self.alerts()), 1)

    def test_evidence(self):
        events = self.burst()
        self.run_detection()

        alert = self.alerts()[0]

        self.assertEqual(alert.event_count, 5)

        self.assertEqual(
            set(alert.evidence_ids),
            {str(event.id) for event in events},
        )

        self.assertEqual(
            alert.window_start, events[0].occurred_at
        )

        self.assertEqual(
            alert.window_end, events[-1].occurred_at
        )

    def test_source_ip(self):
        self.burst()
        self.run_detection()

        self.assertEqual(
            str(self.alerts()[0].src_ip),
            "192.168.56.105",
        )

    def test_server_errors_multiple_clients(self):
        for i in range(5):
            self.add_event(
                i,
                status_code=500,
                src_ip=f"192.168.56.{100+i}",
            )

        self.run_detection()

        alert = self.alerts()[0]

        self.assertEqual(
            alert.rule_id, NGINX_SERVER_ERRORS
        )

        self.assertIsNone(alert.src_ip)
        self.assertEqual(alert.event_count, 5)

    def test_duplicate_log(self):
        events = [
            self.add_event(i)
            for i in range(4)
        ]

        with self.assertRaises(IntegrityError) as error:
            with self.db.begin_nested():
                self.add_event(
                    5,
                    docker_log_id=events[0].payload[
                        "docker_log_id"
                    ],
                )

        self.assertEqual(
            error.exception.orig.sqlstate,
            "23505",
        )

        self.assertEqual(self.run_detection()[1], 0)

    def test_server_isolation(self):
        for i in range(4):
            self.add_event(i)

        self.add_event(5, agent=1)

        self.assertEqual(self.run_detection()[1], 0)

    def test_ip_isolation(self):
        for i in range(4):
            self.add_event(i)

        self.add_event(
            5,
            src_ip="192.168.56.106",
        )

        self.assertEqual(self.run_detection()[1], 0)

    def test_container_isolation(self):
        for i in range(4):
            self.add_event(i, status_code=500)

        self.add_event(
            5,
            status_code=500,
            container_name="nginx-other",
        )

        self.assertEqual(self.run_detection()[1], 0)

    def test_synthetic_excluded(self):
        for i in range(5):
            self.add_event(
                i,
                synthetic=True,
                url_path="/.env",
            )

        self.assertEqual(self.run_detection()[1], 0)

    def test_late_event_overlap(self):
        for offset in (10, 20, 30, 40, 50):
            self.add_event(offset)

        self.assertEqual(self.run_detection()[1], 1)

        self.add_event(
            0,
            received_offset=100,
        )

        self.assertEqual(self.run_detection()[1], 0)
        self.assertEqual(len(self.alerts()), 1)

    def test_since_filter(self):
        self.burst()

        since = self.start + timedelta(seconds=100)

        self.assertEqual(
            self.run_detection(since=since)[1], 0
        )

    def test_recent_delivery_of_old_event(self):
        for i in range(4):
            self.add_event(i)

        self.add_event(
            5,
            received_offset=200,
        )

        since = self.start + timedelta(seconds=100)

        self.assertEqual(
            self.run_detection(since=since)[1], 1
        )

    def test_independent_series(self):
        self.burst()

        for i in range(5):
            self.add_event(300 + i)

        self.assertEqual(self.run_detection()[1], 2)
        self.assertEqual(len(self.alerts()), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
