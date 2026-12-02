import asyncio
import os
import unittest

from time import monotonic
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.parse import urlencode
from uuid import uuid4

from fastapi import HTTPException, Request

from app.ui import (
    COOKIE,
    sessions,
    source_form_csrf,
    source_token_revision,
    source_management_page,
    source_agent_page,
    source_server_submit,
    source_agent_submit,
    source_state_submit,
    source_token_submit,
    issue_source_token,
)


ORIGIN = "https://siem.lab.test:9443"


class AgentWebSecurityTests(unittest.TestCase):

    def setUp(self):
        self.db = MagicMock()
        self.token = uuid4().hex
        self.agent_id = uuid4()

        sessions[self.token] = monotonic() + 60
        self.addCleanup(sessions.pop, self.token, None)

        env = patch.dict(os.environ, {
            "SIEM_UI_ORIGIN": ORIGIN,
            "SIEM_UI_PASSWORD_HASH": (
                "00" * 16 + ":" + "00" * 32
            ),
        })

        env.start()
        self.addCleanup(env.stop)

    def form(self, purpose, **fields):
        return {
            **fields,
            "csrf_token": source_form_csrf(
                self.token, purpose
            ),
        }

    def request(
        self,
        data=None,
        *,
        authenticated=True,
        origin=ORIGIN,
        content_type="application/x-www-form-urlencoded",
        raw=None,
        method="POST",
    ):
        headers = [
            (b"content-type", content_type.encode()),
        ]

        if origin is not None:
            headers.append((b"origin", origin.encode()))

        if authenticated:
            headers.append((
                b"cookie",
                f"{COOKIE}={self.token}".encode(),
            ))

        body = (
            raw
            if raw is not None
            else urlencode(data or {}).encode()
        )

        async def receive():
            return {
                "type": "http.request",
                "body": body,
                "more_body": False,
            }

        return Request({
            "type": "http",
            "method": method,
            "scheme": "https",
            "path": "/ui/sources",
            "headers": headers,
            "query_string": b"",
        }, receive)

    def server_form(self):
        return self.form(
            "register-server",
            hostname="test-server",
            ip_address="192.0.2.10",
        )

    def assert_status(self, expected, coroutine):
        with self.assertRaises(HTTPException) as ctx:
            asyncio.run(coroutine)

        self.assertEqual(
            ctx.exception.status_code, expected
        )

    def test_requires_authentication(self):
        request = self.request(
            self.server_form(),
            authenticated=False,
        )

        self.assert_status(
            401, source_server_submit(request, self.db)
        )

    def test_wrong_origin(self):
        request = self.request(
            self.server_form(),
            origin="https://invalid.example",
        )

        self.assert_status(
            403, source_server_submit(request, self.db)
        )

    def test_invalid_csrf(self):
        data = self.server_form()
        data["csrf_token"] = "invalid"

        self.assert_status(
            403,
            source_server_submit(
                self.request(data), self.db
            ),
        )

    def test_wrong_content_type(self):
        self.assert_status(
            415,
            source_server_submit(
                self.request(
                    self.server_form(),
                    content_type="application/json",
                ),
                self.db,
            ),
        )

    def test_duplicate_fields(self):
        raw = (
            urlencode(self.server_form())
            + "&hostname=duplicate"
        ).encode()

        self.assert_status(
            400,
            source_server_submit(
                self.request(raw=raw), self.db
            ),
        )

    def test_body_limit(self):
        self.assert_status(
            413,
            source_server_submit(
                self.request(raw=b"x" * 8193),
                self.db,
            ),
        )

    def test_invalid_ip(self):
        data = self.server_form()
        data["ip_address"] = "not-an-address"

        response = asyncio.run(
            source_server_submit(
                self.request(data), self.db
            )
        )

        self.assertEqual(response.status_code, 422)
        self.assertIn(
            "Не удалось зарегистрировать источник".encode(),
            response.body,
        )

    def test_registration_conflict(self):
        with patch(
            "app.ui.save_source_registration",
            side_effect=HTTPException(409),
        ):
            response = asyncio.run(
                source_server_submit(
                    self.request(self.server_form()),
                    self.db,
                )
            )

        self.assertEqual(response.status_code, 409)

    def test_invalid_agent_registration(self):
        data = self.form(
            "register-agent",
            server_id="invalid",
            name="test-agent",
            version="1.0",
        )

        response = asyncio.run(
            source_agent_submit(
                self.request(data), self.db
            )
        )

        self.assertEqual(response.status_code, 422)

    def test_server_registration(self):
        server_id = uuid4()

        with patch(
            "app.ui.save_source_registration",
            return_value=server_id,
        ) as save:
            response = asyncio.run(
                source_server_submit(
                    self.request(self.server_form()),
                    self.db,
                )
            )

        self.assertEqual(response.status_code, 303)
        self.assertIn(
            str(server_id), response.headers["location"]
        )
        self.assertEqual(
            save.call_args.args[2].hostname,
            "test-server",
        )

    def test_agent_registration(self):
        data = self.form(
            "register-agent",
            server_id=str(uuid4()),
            name="test-collector",
            version="1.0",
        )

        with patch(
            "app.ui.save_source_registration",
            return_value=self.agent_id,
        ):
            response = asyncio.run(
                source_agent_submit(
                    self.request(data), self.db
                )
            )

        self.assertEqual(response.status_code, 303)
        self.assertTrue(
            response.headers["location"].endswith(
                str(self.agent_id)
            )
        )

    def test_state_confirmation_required(self):
        data = self.form(
            f"state:{self.agent_id}",
            enabled="false",
            confirm="no",
        )

        self.assert_status(
            422,
            source_state_submit(
                self.agent_id,
                self.request(data),
                self.db,
            ),
        )

    def test_state_change(self):
        data = self.form(
            f"state:{self.agent_id}",
            enabled="false",
            confirm="yes",
        )

        with patch("app.ui.save_source_state") as save:
            response = asyncio.run(
                source_state_submit(
                    self.agent_id,
                    self.request(data),
                    self.db,
                )
            )

        self.assertEqual(response.status_code, 303)

        save.assert_called_once_with(
            self.db, self.agent_id, False
        )

    def test_stale_token_revision(self):
        revision = source_token_revision(
            self.token,
            self.agent_id,
            "old-hash",
        )

        with (
            patch(
                "app.ui.get_agent_for_update",
                return_value=SimpleNamespace(
                    token_hash="new-hash"
                ),
            ),
            patch("app.ui.rotate_agent_token") as rotate,
            patch("app.ui.commit_source_db") as commit,
        ):
            with self.assertRaises(HTTPException) as ctx:
                issue_source_token(
                    self.db,
                    self.agent_id,
                    self.token,
                    revision,
                )

        self.assertEqual(ctx.exception.status_code, 409)
        rotate.assert_not_called()
        commit.assert_not_called()

    def test_token_confirmation_required(self):
        data = self.form(
            f"token:{self.agent_id}",
            confirm="no",
            revision="test",
        )

        self.assert_status(
            422,
            source_token_submit(
                self.agent_id,
                self.request(data),
                self.db,
            ),
        )

    def test_token_response_no_store(self):
        data = self.form(
            f"token:{self.agent_id}",
            confirm="yes",
            revision="test",
        )

        secret = "siem_agent_test_only_fake_token"

        with patch(
            "app.ui.issue_source_token",
            return_value=secret,
        ):
            response = asyncio.run(
                source_token_submit(
                    self.agent_id,
                    self.request(data),
                    self.db,
                )
            )

        self.assertIn(
            "no-store",
            response.headers["cache-control"],
        )
        self.assertIn(secret.encode(), response.body)

    def test_agent_card_does_not_expose_hash(self):
        agent = SimpleNamespace(
            id=self.agent_id,
            server_id=uuid4(),
            name="test-collector",
            version="1.0",
            is_active=True,
            last_seen_at=None,
            token_hash="a" * 64,
        )

        server = SimpleNamespace(
            hostname="test-server",
            ip_address="192.0.2.10",
        )

        self.db.get.side_effect = [agent, server]

        response = source_agent_page(
            self.agent_id,
            self.request(method="GET"),
            self.db,
        )

        self.assertNotIn(
            agent.token_hash.encode(), response.body
        )
        self.assertIn(
            b"test-collector", response.body
        )

    def test_management_page_requires_login(self):
        response = source_management_page(
            self.request(
                authenticated=False,
                method="GET",
            ),
            db=self.db,
        )

        self.assertEqual(response.status_code, 303)
        self.assertEqual(
            response.headers["location"],
            "/ui/login",
        )
