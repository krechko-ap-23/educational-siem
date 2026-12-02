import asyncio
import os
import unittest

from time import monotonic
from unittest.mock import MagicMock, patch
from urllib.parse import urlencode
from uuid import uuid4

from fastapi import HTTPException, Request

from app.ui import (
    COOKIE,
    sessions,
    source_form_csrf,
    system_settings_page,
    monitoring_settings_submit,
)


ORIGIN = "https://siem.lab.test:9443"

HEALTH = {
    "database_online": True,
    "database_version": "17",
    "revision": "test_revision",
    "monitoring_minutes": 5,
}


class SettingsWebTests(unittest.TestCase):

    def setUp(self):
        self.db = MagicMock()
        self.token = uuid4().hex

        sessions[self.token] = monotonic() + 60

        self.addCleanup(
            sessions.pop, self.token, None
        )

        self.admin_secret = "a-private-token-" + "x" * 32

        env = patch.dict(os.environ, {
            "SIEM_UI_ORIGIN": ORIGIN,
            "SIEM_UI_PASSWORD_HASH": (
                "00" * 16 + ":" + "00" * 32
            ),
            "SIEM_ADMIN_TOKEN": self.admin_secret,
        })

        env.start()
        self.addCleanup(env.stop)

    def request(
        self,
        *,
        method="GET",
        authenticated=True,
        minutes="5",
        csrf=None,
    ):
        headers = [
            (b"origin", ORIGIN.encode()),
            (
                b"content-type",
                b"application/x-www-form-urlencoded",
            ),
        ]

        if authenticated:
            headers.append((
                b"cookie",
                f"{COOKIE}={self.token}".encode(),
            ))

        body = urlencode({
            "minutes": minutes,
            "csrf_token": (
                csrf if csrf is not None
                else source_form_csrf(
                    self.token,
                    "system-monitoring",
                )
            ),
        }).encode()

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
            "path": "/ui/settings",
            "headers": headers,
            "query_string": b"",
        }, receive)

    def test_settings_requires_login(self):
        response = system_settings_page(
            self.request(authenticated=False),
            self.db,
        )

        self.assertEqual(response.status_code, 303)
        self.assertEqual(
            response.headers["location"],
            "/ui/login",
        )

    def test_default_page_has_no_network_probe(self):
        with (
            patch(
                "app.ui.read_system_health",
                return_value=HEALTH,
            ),
            patch("app.ui.probe_ollama") as probe,
        ):
            response = system_settings_page(
                self.request(), self.db
            )

        probe.assert_not_called()

        self.assertNotIn(
            self.admin_secret.encode(),
            response.body,
        )

        self.assertIn(
            "no-store",
            response.headers["cache-control"],
        )

    def test_explicit_ollama_probe(self):
        with (
            patch(
                "app.ui.read_system_health",
                return_value=HEALTH,
            ),
            patch(
                "app.ui.probe_ollama",
                return_value={"state": "installed"},
            ) as probe,
        ):
            response = system_settings_page(
                self.request(),
                self.db,
                probe="1",
            )

        probe.assert_called_once()

        self.assertEqual(
            response.context["ai_status"]["state"],
            "installed",
        )

    def test_save_monitoring(self):
        request = self.request(
            method="POST",
            minutes="15",
        )

        with patch(
            "app.ui.save_monitoring_settings"
        ) as save:
            response = asyncio.run(
                monitoring_settings_submit(
                    request, self.db
                )
            )

        save.assert_called_once_with(self.db, 15)

        self.assertEqual(response.status_code, 303)
        self.assertEqual(
            response.headers["location"],
            "/ui/settings",
        )

    def test_invalid_minutes(self):
        for value in ("0", "61", "-1", "abc", "1.5"):
            with self.subTest(value=value):
                request = self.request(
                    method="POST",
                    minutes=value,
                )

                with self.assertRaises(
                    HTTPException
                ) as ctx:
                    asyncio.run(
                        monitoring_settings_submit(
                            request, self.db
                        )
                    )

                self.assertEqual(
                    ctx.exception.status_code, 422
                )

    def test_invalid_csrf(self):
        request = self.request(
            method="POST",
            csrf="invalid",
        )

        with self.assertRaises(HTTPException) as ctx:
            asyncio.run(
                monitoring_settings_submit(
                    request, self.db
                )
            )

        self.assertEqual(
            ctx.exception.status_code, 403
        )
