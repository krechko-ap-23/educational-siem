import unittest
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import text

from app.database import SessionLocal
from app.models import Agent, Event
from app.correlate import FIND_WINDOWS as TRAINING_QUERY
from app.ssh_real_correlate import FIND_WINDOWS as SSH_QUERY
from app.windows_correlate import FIND_FAILURES as WINDOWS_QUERY
from app.nginx_correlate import FIND_WINDOWS as NGINX_QUERY

from app.rule_settings import (
    get_rule_query_parameters,
    set_rule_parameters,
)


class RuleQueryParameterTests(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)

        for table in (
            "agents", "events", "rule_settings", "audit_logs"
        ):
            self.db.execute(text(
                f"CREATE TEMP TABLE {table} "
                f"(LIKE public.{table} INCLUDING ALL) "
                "ON COMMIT DROP"
            ))

        self.agent = Agent(
            id=uuid4(),
            server_id=uuid4(),
            name="parameter-test-agent",
        )
        self.db.add(self.agent)
        self.db.flush()

        self.start = (
            datetime.now(timezone.utc) + timedelta(minutes=1)
        )

    def add_events(self, source, payload_factory):
        for index in range(5):
            self.db.add(Event(
                id=uuid4(),
                agent_id=self.agent.id,
                occurred_at=self.start + timedelta(seconds=index * 30),
                severity="info",
                source=source,
                message="Parameter test",
                payload=payload_factory(index),
            ))

        self.db.flush()

    def count_windows(self, query, parameters=None):
        return len(
            self.db.execute(
                query, parameters or {}
            ).mappings().all()
        )

    def check_parameters(self, rule_id, query):

        # Исходные пять событий обнаруживаются.
        self.assertEqual(self.count_windows(query), 1)

        # Повышенный порог: срабатываний быть не должно.
        set_rule_parameters(self.db, rule_id, 6, 300)

        self.assertEqual(
            self.count_windows(
                query,
                get_rule_query_parameters(self.db, rule_id),
            ),
            0,
        )

        # Недостаточное временное окно.
        set_rule_parameters(self.db, rule_id, 5, 119)

        self.assertEqual(
            self.count_windows(
                query,
                get_rule_query_parameters(self.db, rule_id),
            ),
            0,
        )

        # Граница окна включительно.
        set_rule_parameters(self.db, rule_id, 5, 120)

        self.assertEqual(
            self.count_windows(
                query,
                get_rule_query_parameters(self.db, rule_id),
            ),
            1,
        )

        # События до начала действия новой конфигурации
        # не участвуют в новых срабатываниях.
        parameters = get_rule_query_parameters(
            self.db, rule_id
        )

        parameters["parameters_since"] = (
            self.start + timedelta(seconds=1)
        )

        self.assertEqual(
            self.count_windows(query, parameters),
            0,
        )

    def test_training_ssh_parameters(self):
        self.add_events(
            "linux.journald",
            lambda index: {
                "event_type": "authentication_failure",
                "service": "ssh",
                "outcome": "failure",
                "synthetic": True,
                "src_ip": "192.0.2.10",
            },
        )

        self.check_parameters(
            "ssh_failed_login_v1", TRAINING_QUERY
        )

    def test_real_ssh_parameters(self):
        self.add_events(
            "linux.journald",
            lambda index: {
                "event_type": "authentication_failure",
                "service": "ssh",
                "outcome": "failure",
                "synthetic": False,
                "src_ip": "192.0.2.10",
            },
        )

        self.check_parameters(
            "ssh_real_failed_login_v1", SSH_QUERY
        )

    def test_windows_parameters(self):
        self.add_events(
            "windows.security",
            lambda index: {
                "event_id": 4625,
                "log_name": "Security",
                "record_id": index + 1,
                "synthetic": False,
                "event_data": {
                    "TargetUserName": "lab-user",
                    "TargetDomainName": "LAB",
                    "LogonType": "3",
                },
            },
        )

        self.check_parameters(
            "windows_failed_login_v1", WINDOWS_QUERY
        )

    def test_nginx_parameters(self):
        self.add_events(
            "nginx.access",
            lambda index: {
                "status_code": 404,
                "src_ip": "192.0.2.10",
                "synthetic": False,
            },
        )

        self.check_parameters(
            "nginx_http_404_burst_v1", NGINX_QUERY
        )
