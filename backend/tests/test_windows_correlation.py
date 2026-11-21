import unittest
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.database import SessionLocal
from app.models import Agent, Event, Server
from app.windows_correlate import FIND_FAILURES


class WindowsCorrelationTests(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)
        self.addCleanup(self.db.rollback)

        self.servers = [
            Server(hostname="windows-test-" + uuid4().hex)
            for _ in range(2)
        ]
        self.db.add_all(self.servers)
        self.db.flush()

        self.agents = [
            Agent(
                server_id=server.id,
                name="windows-test-agent"
            )
            for server in self.servers
        ]
        self.db.add_all(self.agents)
        self.db.flush()

        self.record_counter = 0

    def add_attempts(
        self,
        offsets,
        username="siem-test",
        server=0,
        logon_type="2",
    ):
        base = datetime(
            2026, 11, 18,
            tzinfo=timezone.utc
        )

        computer = f"WINDOWS0{server + 1}"

        for offset in offsets:
            self.record_counter += 1

            self.db.add(Event(
                agent_id=self.agents[server].id,
                occurred_at=base + timedelta(seconds=offset),
                severity="warning",
                source="windows.security",
                message="Windows test failed logon",
                payload={
                    "event_id": 4625,
                    "log_name": "Security",
                    "computer": computer,
                    "record_id": str(
                        500000 + self.record_counter
                    ),
                    "event_data": {
                        "TargetUserName": username,
                        "TargetDomainName": computer,
                        "LogonType": logon_type,
                        "IpAddress": "::1",
                    },
                },
            ))

    def get_windows(self):
        self.db.flush()

        server_ids = {
            server.id for server in self.servers
        }

        return [
            row
            for row in self.db.execute(
                FIND_FAILURES
            ).mappings()
            if row["server_id"] in server_ids
        ]

    def test_four_attempts_do_not_trigger(self):
        self.add_attempts([0, 30, 60, 90])

        self.assertEqual(self.get_windows(), [])

    def test_five_attempts_trigger(self):
        self.add_attempts([0, 60, 120, 180, 240])

        windows = self.get_windows()

        self.assertEqual(len(windows), 1)
        self.assertEqual(windows[0]["event_count"], 5)
        self.assertEqual(
            len(windows[0]["evidence_ids"]), 5
        )
        self.assertEqual(
            windows[0]["subject_key"],
            "user:windows01\\siem-test"
        )

    def test_different_users_do_not_combine(self):
        self.add_attempts(
            [0, 30, 60],
            username="user-a"
        )
        self.add_attempts(
            [90, 120],
            username="user-b"
        )

        self.assertEqual(self.get_windows(), [])

    def test_different_servers_do_not_combine(self):
        self.add_attempts(
            [0, 30, 60],
            server=0
        )
        self.add_attempts(
            [90, 120],
            server=1
        )

        self.assertEqual(self.get_windows(), [])

    def test_batch_logons_are_excluded(self):
        self.add_attempts(
            [0, 30, 60, 90, 120],
            logon_type="4"
        )

        self.assertEqual(self.get_windows(), [])


    def test_alert_created_without_duplicates(self):
        from contextlib import nullcontext, redirect_stdout
        from io import StringIO
        from unittest.mock import patch

        from sqlalchemy import select, text
        from app.database import database_url
        from app.models import Alert
        from app.windows_correlate import run_rule

        self.assertEqual(
            database_url.database, "siem_windows_test"
        )

        self.add_attempts([0, 60, 120, 180, 240])
        self.db.flush()

        scoped_query = text(
            "SELECT * FROM ("
            + FIND_FAILURES.text
            + ") AS candidate WHERE server_id = :server_id"
        ).bindparams(server_id=self.servers[0].id)

        with (
            patch(
                "app.windows_correlate.FIND_FAILURES",
                scoped_query,
            ),
            patch(
                "app.windows_correlate.SessionLocal"
            ) as sessions,
            redirect_stdout(StringIO()),
        ):
            sessions.begin.return_value = nullcontext(self.db)

            run_rule(apply_changes=True)

            query = select(Alert).where(
                Alert.rule_id == "windows_failed_login_v1",
                Alert.server_id == self.servers[0].id,
            )

            alerts = self.db.scalars(query).all()

            self.assertEqual(len(alerts), 1)

            alert = alerts[0]
            original_id = alert.id

            self.assertEqual(alert.event_count, 5)
            self.assertEqual(len(alert.evidence_ids), 5)
            self.assertEqual(
                alert.subject_key,
                "user:windows01\\siem-test",
            )
            self.assertIsNone(alert.src_ip)
            self.assertFalse(alert.synthetic)

            run_rule(apply_changes=True)

            alerts = self.db.scalars(query).all()

            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0].id, original_id)


    def test_late_event_updates_existing_alert(self):
        from contextlib import nullcontext
        from unittest.mock import patch

        from sqlalchemy import select, text
        from app.models import Alert
        from app.database import database_url
        from app.windows_correlate import run_rule

        self.assertEqual(
            database_url.database, "siem_windows_test"
        )

        self.add_attempts([0, 60, 120, 180, 240])
        self.db.flush()

        scoped_query = text(
            "SELECT * FROM ("
            + FIND_FAILURES.text
            + ") AS candidate WHERE server_id = :server_id"
        ).bindparams(server_id=self.servers[0].id)

        window_end = datetime(
            2026, 11, 18, tzinfo=timezone.utc
        ) + timedelta(seconds=240)

        alert_query = select(Alert).where(
            Alert.rule_id == "windows_failed_login_v1",
            Alert.server_id == self.servers[0].id,
            Alert.window_end == window_end,
        )

        with (
            patch(
                "app.windows_correlate.FIND_FAILURES",
                scoped_query,
            ),
            patch(
                "app.windows_correlate.SessionLocal"
            ) as sessions,
        ):
            sessions.begin.return_value = nullcontext(self.db)

            run_rule(apply_changes=True)

            alert = self.db.scalar(alert_query)
            self.assertIsNotNone(alert)
            self.assertEqual(alert.event_count, 5)

            original_id = alert.id

            # Шестое событие поступило позже,
            # но произошло внутри уже найденного окна.
            self.add_attempts([30])
            self.db.flush()

            run_rule(apply_changes=True)
            self.db.flush()
            self.db.expire_all()

            updated = self.db.scalar(alert_query)

            self.assertEqual(updated.id, original_id)
            self.assertEqual(updated.event_count, 6)
            self.assertEqual(len(updated.evidence_ids), 6)

            alerts = self.db.scalars(
                select(Alert).where(
                    Alert.rule_id == "windows_failed_login_v1",
                    Alert.server_id == self.servers[0].id,
                )
            ).all()

            self.assertEqual(
                len(alerts), 1,
                "Одна серия попыток входа не должна создавать несколько предупреждений"
            )


    def test_newer_event_reuses_existing_alert(self):
        from contextlib import nullcontext, redirect_stdout
        from io import StringIO
        from unittest.mock import patch
        from sqlalchemy import select, text
        from app.models import Alert
        from app.database import database_url
        from app.windows_correlate import run_rule

        self.assertEqual(
            database_url.database, "siem_windows_test"
        )

        self.add_attempts([0, 60, 120, 180, 240])
        self.db.flush()

        scoped_query = text(
            "SELECT * FROM ("
            + FIND_FAILURES.text
            + ") AS candidate WHERE server_id = :server_id"
        ).bindparams(server_id=self.servers[0].id)

        alert_query = select(Alert).where(
            Alert.rule_id == "windows_failed_login_v1",
            Alert.server_id == self.servers[0].id,
        )

        with (
            patch(
                "app.windows_correlate.FIND_FAILURES",
                scoped_query,
            ),
            patch(
                "app.windows_correlate.SessionLocal"
            ) as sessions,
            redirect_stdout(StringIO()),
        ):
            sessions.begin.return_value = nullcontext(self.db)

            run_rule(apply_changes=True)

            original = self.db.scalars(alert_query).all()
            self.assertEqual(len(original), 1)
            original_id = original[0].id

            # Новая попытка происходит через 300 секунд.
            self.add_attempts([300])
            self.db.flush()

            run_rule(apply_changes=True)
            self.db.flush()
            self.db.expire_all()

            alerts = self.db.scalars(alert_query).all()

            self.assertEqual(
                len(alerts), 1,
                "Продолжение атаки создало лишний инцидент"
            )
            self.assertEqual(alerts[0].id, original_id)
            self.assertEqual(alerts[0].event_count, 6)
            self.assertEqual(len(alerts[0].evidence_ids), 6)


    def test_separate_attack_creates_new_alert(self):
        from contextlib import nullcontext, redirect_stdout
        from io import StringIO
        from unittest.mock import patch

        from sqlalchemy import select, text
        from app.database import database_url
        from app.models import Alert
        from app.windows_correlate import run_rule

        self.assertEqual(
            database_url.database, "siem_windows_test"
        )

        self.add_attempts([0, 60, 120, 180, 240])
        self.db.flush()

        scoped_query = text(
            "SELECT * FROM ("
            + FIND_FAILURES.text
            + ") AS candidate WHERE server_id = :server_id"
        ).bindparams(server_id=self.servers[0].id)

        alert_query = select(Alert).where(
            Alert.rule_id == "windows_failed_login_v1",
            Alert.server_id == self.servers[0].id,
        )

        with (
            patch(
                "app.windows_correlate.FIND_FAILURES",
                scoped_query,
            ),
            patch(
                "app.windows_correlate.SessionLocal"
            ) as sessions,
            redirect_stdout(StringIO()),
        ):
            sessions.begin.return_value = nullcontext(self.db)

            run_rule(apply_changes=True)
            self.db.flush()

            first_alerts = self.db.scalars(alert_query).all()
            self.assertEqual(len(first_alerts), 1)
            first_id = first_alerts[0].id

            # Новая серия после длительного перерыва.
            self.add_attempts(
                [900, 960, 1020, 1080, 1140]
            )
            self.db.flush()

            run_rule(apply_changes=True)
            self.db.flush()
            self.db.expire_all()

            alerts = self.db.scalars(alert_query).all()

            self.assertEqual(len(alerts), 2)
            self.assertIn(first_id, [a.id for a in alerts])
            self.assertTrue(
                all(a.event_count == 5 for a in alerts)
            )
            self.assertTrue(
                all(len(a.evidence_ids) == 5 for a in alerts)
            )

            # Повторный запуск не создаёт дубликатов.
            run_rule(apply_changes=True)
            self.db.flush()

            alerts = self.db.scalars(alert_query).all()
            self.assertEqual(len(alerts), 2)


if __name__ == "__main__":
    unittest.main()
