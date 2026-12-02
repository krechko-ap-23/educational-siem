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
    rule_state_csrf,
    rule_parameters_csrf,
    rule_state_submit,
    rule_parameters_submit,
)


ORIGIN = "https://siem.lab.test:9443"
RULE_ID = "ssh_failed_login_v1"


class RuleWebSecurityTests(unittest.TestCase):

    def setUp(self):
        self.db = MagicMock()
        self.token = uuid4().hex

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

    def form(self, kind):
        if kind == "state":
            return {
                "enabled": "false",
                "csrf_token": rule_state_csrf(self.token),
            }

        return {
            "threshold": "8",
            "window_seconds": "180",
            "operation": "save",
            "csrf_token": rule_parameters_csrf(self.token),
        }

    def submit(
        self,
        kind,
        fields=None,
        authenticated=True,
        origin=ORIGIN,
        rule_id=RULE_ID,
    ):
        if fields is None:
            fields = self.form(kind)

        body = urlencode(fields).encode()

        headers = [
            (b"origin", origin.encode()),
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

        async def receive():
            return {
                "type": "http.request",
                "body": body,
                "more_body": False,
            }

        request = Request({
            "type": "http",
            "method": "POST",
            "scheme": "https",
            "path": f"/ui/rules/{rule_id}/{kind}",
            "headers": headers,
            "query_string": b"",
        }, receive=receive)

        handler = (
            rule_state_submit
            if kind == "state"
            else rule_parameters_submit
        )

        return asyncio.run(
            handler(rule_id, request, self.db)
        )

    def assert_rejected(self, status, kind, **kwargs):
        with self.assertRaises(HTTPException) as error:
            self.submit(kind, **kwargs)

        self.assertEqual(error.exception.status_code, status)

    def test_valid_state_change(self):
        with patch("app.ui.commit_rule_state") as commit:
            response = self.submit("state")

        self.assertEqual(response.status_code, 303)
        commit.assert_called_once_with(
            self.db, RULE_ID, False
        )

    def test_valid_parameter_change(self):
        with patch("app.ui.commit_rule_parameters") as commit:
            response = self.submit("parameters")

        self.assertEqual(response.status_code, 303)
        commit.assert_called_once_with(
            self.db, RULE_ID, 8, 180
        )

    def test_reset_parameters(self):
        fields = self.form("parameters")
        fields["operation"] = "reset"

        with patch("app.ui.commit_rule_parameters") as commit:
            response = self.submit("parameters", fields)

        self.assertEqual(response.status_code, 303)
        commit.assert_called_once_with(
            self.db, RULE_ID, None, None
        )

    def test_authentication_required(self):
        for kind in ("state", "parameters"):
            self.assert_rejected(
                401, kind, authenticated=False
            )

    def test_wrong_origin_rejected(self):
        for kind in ("state", "parameters"):
            self.assert_rejected(
                403, kind, origin="https://invalid.example"
            )

    def test_csrf_tokens_are_not_interchangeable(self):
        fields = self.form("state")
        fields["csrf_token"] = rule_parameters_csrf(self.token)

        self.assert_rejected(403, "state", fields=fields)

        fields = self.form("parameters")
        fields["csrf_token"] = rule_state_csrf(self.token)

        self.assert_rejected(403, "parameters", fields=fields)

    def test_invalid_parameters_rejected(self):
        for threshold, seconds in (
            ("1", "120"),
            ("101", "120"),
            ("5", "9"),
            ("5", "3601"),
            ("invalid", "120"),
        ):
            fields = self.form("parameters")
            fields["threshold"] = threshold
            fields["window_seconds"] = seconds

            self.assert_rejected(
                422, "parameters", fields=fields
            )

    def test_duplicate_fields_rejected(self):
        fields = list(self.form("state").items())
        fields.append(("enabled", "true"))

        self.assert_rejected(400, "state", fields=fields)

    def test_unknown_and_fixed_rules_rejected(self):
        self.assert_rejected(
            404, "state", rule_id="unknown_rule"
        )

        self.assert_rejected(
            422,
            "parameters",
            rule_id="windows_user_created_v1",
        )
