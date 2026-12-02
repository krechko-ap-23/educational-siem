import os
import unittest

from datetime import datetime, timedelta, timezone
from time import monotonic
from unittest.mock import patch
from uuid import uuid4

from fastapi import Request
from sqlalchemy import select, text

from app.database import SessionLocal
from app.models import Agent, Server, AuditLog
from app.system_settings import (
    get_agent_recent_minutes,
    set_agent_recent_minutes,
)
from app.ui import COOKIE, sessions, sources_page


class SystemSettingsTests(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)

        for table in (
            "system_settings",
            "audit_logs",
            "servers",
            "agents",
            "events",
        ):
            self.db.execute(text(
                f"CREATE TEMP TABLE {table} "
                f"(LIKE public.{table} INCLUDING ALL) "
                "ON COMMIT DROP"
            ))

    def audit_entries(self):
        self.db.flush()

        return self.db.scalars(
            select(AuditLog)
            .where(
                AuditLog.action == "settings.monitoring"
            )
            .order_by(AuditLog.id)
        ).all()

    def test_default_interval(self):
        self.assertEqual(
            get_agent_recent_minutes(self.db), 5
        )

    def test_change_interval(self):
        self.assertTrue(
            set_agent_recent_minutes(self.db, 15)
        )

        self.db.flush()

        self.assertEqual(
            get_agent_recent_minutes(self.db), 15
        )

        entry = self.audit_entries()[0]

        self.assertEqual(entry.actor, "operator")

        self.assertEqual(
            entry.details,
            {
                "previous_minutes": 5,
                "new_minutes": 15,
            },
        )

    def test_unchanged_interval(self):
        self.assertFalse(
            set_agent_recent_minutes(self.db, 5)
        )

        self.assertEqual(len(self.audit_entries()), 0)

    def test_invalid_interval(self):
        for value in (0, 61, -1, True, 1.5, "10"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    set_agent_recent_minutes(
                        self.db, value
                    )

    def test_restore_default(self):
        set_agent_recent_minutes(self.db, 15)
        self.db.flush()

        set_agent_recent_minutes(self.db, 5)
        self.db.flush()

        self.assertEqual(
            get_agent_recent_minutes(self.db), 5
        )

        self.assertEqual(len(self.audit_entries()), 2)

    def test_rollback(self):
        transaction = self.db.begin_nested()

        set_agent_recent_minutes(self.db, 20)
        self.db.flush()

        transaction.rollback()

        self.assertEqual(
            get_agent_recent_minutes(self.db), 5
        )

        self.assertEqual(len(self.audit_entries()), 0)

    def test_monitoring_uses_saved_interval(self):
        server = Server(
            id=uuid4(),
            hostname="settings-test",
        )

        agent = Agent(
            id=uuid4(),
            server_id=server.id,
            name="settings-test-agent",
            is_active=True,
            last_seen_at=(
                datetime.now(timezone.utc)
                - timedelta(minutes=8)
            ),
        )

        self.db.add_all([server, agent])
        self.db.flush()

        token = uuid4().hex
        sessions[token] = monotonic() + 60

        self.addCleanup(sessions.pop, token, None)

        request = Request({
            "type": "http",
            "method": "GET",
            "scheme": "https",
            "path": "/ui/sources",
            "headers": [
                (
                    b"cookie",
                    f"{COOKIE}={token}".encode(),
                ),
            ],
            "query_string": b"",
        })

        with patch.dict(os.environ, {
            "SIEM_UI_ORIGIN": "https://siem.lab.test:9443",
            "SIEM_UI_PASSWORD_HASH": (
                "00" * 16 + ":" + "00" * 32
            ),
        }):
            response = sources_page(
                request,
                db=self.db,
            )

            self.assertEqual(
                response.context["sources"][0]["connection_state"],
                "stale",
            )

            set_agent_recent_minutes(self.db, 10)
            self.db.flush()

            response = sources_page(
                request,
                db=self.db,
            )

            self.assertEqual(
                response.context["sources"][0]["connection_state"],
                "recent",
            )

            self.assertEqual(
                response.context["recent_minutes"],
                10,
            )
