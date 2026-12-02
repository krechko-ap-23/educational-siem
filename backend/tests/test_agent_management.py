import hashlib
import unittest
from uuid import uuid4

from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import select, text

from app.agent_management import (
    register_server,
    register_agent,
    set_agent_state,
    rotate_agent_token,
)
from app.database import SessionLocal
from app.ingest import require_agent
from app.models import AuditLog
from app.schemas import AgentCreate, ServerCreate


class AgentManagementTests(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)

        for table in ("servers", "agents", "audit_logs"):
            self.db.execute(text(
                f"CREATE TEMP TABLE {table} "
                f"(LIKE public.{table} INCLUDING ALL) "
                "ON COMMIT DROP"
            ))

        self.server = register_server(
            self.db,
            ServerCreate(
                hostname="agent-test",
                ip_address="192.0.2.10",
            ),
        )

        self.agent = register_agent(
            self.db,
            AgentCreate(
                server_id=self.server.id,
                name="test-collector",
                version="1.0",
            ),
        )

        self.db.flush()

    def audit(self, action):
        self.db.flush()

        return self.db.scalars(
            select(AuditLog)
            .where(AuditLog.action == action)
            .order_by(AuditLog.id)
        ).all()

    def authenticate(self, token):
        self.db.flush()

        return require_agent(
            credentials=HTTPAuthorizationCredentials(
                scheme="Bearer",
                credentials=token,
            ),
            db=self.db,
        )

    def assert_rejected(self, token):
        with self.assertRaises(HTTPException) as ctx:
            self.authenticate(token)

        self.assertEqual(ctx.exception.status_code, 401)

    def test_registration(self):
        self.assertTrue(self.agent.is_active)
        self.assertIsNone(self.agent.token_hash)

        self.assertEqual(
            self.audit("server.register")[0].target_id,
            str(self.server.id),
        )

        entry = self.audit("agent.register")[0]

        self.assertEqual(entry.actor, "operator")
        self.assertEqual(
            entry.target_id, str(self.agent.id)
        )
        self.assertEqual(
            entry.details["server_id"],
            str(self.server.id),
        )

    def test_token_issue(self):
        token = rotate_agent_token(
            self.db, self.agent.id
        )

        self.assertEqual(
            self.agent.token_hash,
            hashlib.sha256(token.encode()).hexdigest(),
        )

        self.assertEqual(
            self.authenticate(token).id,
            self.agent.id,
        )

        self.assertEqual(
            self.audit("agent.token")[0].details,
            {"replaced": False},
        )

    def test_token_rotation(self):
        old = rotate_agent_token(
            self.db, self.agent.id
        )
        self.db.flush()

        new = rotate_agent_token(
            self.db, self.agent.id
        )

        self.assertNotEqual(old, new)
        self.assert_rejected(old)

        self.assertEqual(
            self.authenticate(new).id,
            self.agent.id,
        )

        self.assertEqual(
            self.audit("agent.token")[-1].details,
            {"replaced": True},
        )

    def test_disable_and_enable(self):
        token = rotate_agent_token(
            self.db, self.agent.id
        )
        self.db.flush()

        self.assertTrue(
            set_agent_state(
                self.db, self.agent.id, False
            )
        )

        self.assert_rejected(token)

        self.assertTrue(
            set_agent_state(
                self.db, self.agent.id, True
            )
        )

        self.assertEqual(
            self.authenticate(token).id,
            self.agent.id,
        )

        self.assertEqual(
            len(self.audit("agent.state")), 2
        )

    def test_unchanged_state(self):
        self.assertFalse(
            set_agent_state(
                self.db, self.agent.id, True
            )
        )

        self.assertEqual(
            len(self.audit("agent.state")), 0
        )

    def test_disabled_agent_token_rejected(self):
        set_agent_state(
            self.db, self.agent.id, False
        )
        self.db.flush()

        with self.assertRaises(HTTPException) as ctx:
            rotate_agent_token(
                self.db, self.agent.id
            )

        self.assertEqual(ctx.exception.status_code, 409)
        self.assertIsNone(self.agent.token_hash)

    def test_unknown_agent(self):
        with self.assertRaises(HTTPException) as ctx:
            set_agent_state(
                self.db, uuid4(), False
            )

        self.assertEqual(ctx.exception.status_code, 404)

    def test_api_actor(self):
        set_agent_state(
            self.db,
            self.agent.id,
            False,
            actor="api_admin",
        )

        self.assertEqual(
            self.audit("agent.state")[0].actor,
            "api_admin",
        )

    def test_transaction_rollback(self):
        transaction = self.db.begin_nested()

        set_agent_state(
            self.db, self.agent.id, False
        )

        self.db.flush()
        transaction.rollback()

        self.db.refresh(self.agent)

        self.assertTrue(self.agent.is_active)
        self.assertEqual(
            len(self.audit("agent.state")), 0
        )
