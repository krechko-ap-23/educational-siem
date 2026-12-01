import contextlib
import io
import json
import ssl
import stat
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from uuid import uuid4

from scripts import register_agent


class AgentRegistrationTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.directory = Path(directory.name)
        self.directory.chmod(0o700)

        self.output = self.directory / "agent-token.json"

        self.server_id = str(uuid4())
        self.agent_id = str(uuid4())
        self.token = "siem_agent_" + "A" * 43
        self.admin_token = "B" * 48

        self.server = {
            "id": self.server_id,
        }

        self.agent = {
            "id": self.agent_id,
            "server_id": self.server_id,
            "is_active": True,
        }

        self.credentials = {
            "agent_id": self.agent_id,
            "token": self.token,
        }

        self.responses = [
            self.server,
            self.agent,
            self.credentials,
        ]

    def register(
        self,
        responses=None,
        url="https://localhost:9443",
        existing_server=False,
        admin_token=None,
    ):
        if responses is None:
            responses = self.responses

        args = [
            "register_agent.py",
            "--url", url,
            "--ca", "test-ca.crt",
            "--name", "test-agent",
            "--output", str(self.output),
            "--admin-token-stdin",
        ]

        if existing_server:
            args += ["--server-id", self.server_id]
        else:
            args += ["--hostname", "test-server"]

        self.opener = Mock()

        self.opener.open.side_effect = [
            item if isinstance(item, Exception)
            else io.BytesIO(json.dumps(item).encode())
            for item in responses
        ]

        stdout = io.StringIO()
        stderr = io.StringIO()

        if admin_token is None:
            admin_token = self.admin_token

        context = ssl.create_default_context()

        with (
            patch.object(sys, "argv", args),
            patch.object(
                sys, "stdin", io.StringIO(admin_token + "\n")
            ),
            patch.object(
                register_agent,
                "build_opener",
                return_value=self.opener,
            ),
            patch.object(
                register_agent.ssl,
                "create_default_context",
                return_value=context,
            ),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            register_agent.main()

        return stdout.getvalue()

    def test_registration(self):
        output = self.register()

        self.assertEqual(
            json.loads(self.output.read_text()),
            self.credentials,
        )

        self.assertEqual(
            stat.S_IMODE(self.output.stat().st_mode),
            0o600,
        )

        self.assertIn("REGISTRATION: SUCCESS", output)
        self.assertNotIn(self.token, output)
        self.assertNotIn(self.admin_token, output)

        requests = [
            call.args[0]
            for call in self.opener.open.call_args_list
        ]

        self.assertEqual(
            [req.get_method() for req in requests],
            ["POST", "POST", "POST"],
        )

    def test_existing_server(self):
        self.register(existing_server=True)

        first = self.opener.open.call_args_list[0].args[0]

        self.assertEqual(first.get_method(), "GET")
        self.assertTrue(
            first.full_url.endswith("/servers/" + self.server_id)
        )

    def test_existing_server_mismatch(self):
        with self.assertRaisesRegex(
            RuntimeError, "Server ID mismatch"
        ):
            self.register(
                responses=[{"id": str(uuid4())}],
                existing_server=True,
            )

        self.assertFalse(self.output.exists())

    def test_existing_file_preserved(self):
        self.output.write_text("existing data")

        with self.assertRaises(SystemExit):
            self.register()

        self.assertEqual(
            self.output.read_text(), "existing data"
        )

        self.opener.open.assert_not_called()

    def test_http_rejected(self):
        with self.assertRaises(SystemExit):
            self.register(url="http://localhost:9000")

        self.assertFalse(self.output.exists())

    def test_public_directory_rejected(self):
        self.directory.chmod(0o755)

        try:
            with self.assertRaises(SystemExit):
                self.register()
        finally:
            self.directory.chmod(0o700)

        self.assertFalse(self.output.exists())

    def test_bad_token_response(self):
        credentials = dict(self.credentials)
        credentials["token"] = "invalid"

        with self.assertRaisesRegex(
            RuntimeError, "Invalid agent token"
        ):
            self.register(
                responses=[
                    self.server, self.agent, credentials
                ]
            )

        self.assertFalse(self.output.exists())

    def test_wrong_agent_id(self):
        credentials = dict(self.credentials)
        credentials["agent_id"] = str(uuid4())

        with self.assertRaisesRegex(
            RuntimeError, "Agent ID mismatch"
        ):
            self.register(
                responses=[
                    self.server, self.agent, credentials
                ]
            )

        self.assertFalse(self.output.exists())

    def test_unauthorized(self):
        error = HTTPError(
            "https://localhost:9443/servers",
            401,
            "Unauthorized",
            {},
            None,
        )

        with self.assertRaisesRegex(
            RuntimeError, "HTTP 401"
        ):
            self.register(responses=[error])

        self.assertFalse(self.output.exists())

    def test_missing_admin_token(self):
        with self.assertRaisesRegex(
            RuntimeError, "Invalid admin token"
        ):
            self.register(admin_token="")

        self.assertFalse(self.output.exists())

    def test_redirect_disabled(self):
        result = register_agent.NoRedirect().redirect_request(
            None, None, 302, "", {}, "https://other.test"
        )

        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
