import asyncio
import os
import unittest
from time import monotonic
from unittest.mock import patch
from urllib.parse import urlencode
from uuid import UUID, uuid4

from fastapi import HTTPException, Request
from sqlalchemy import delete

from app.database import SessionLocal
from app.lab_runner import SCENARIOS, save_scenario_run
from app.models import LabRun
from app.ui import (
    COOKIE,
    lab_page,
    lab_run_csrf,
    lab_run_detail,
    lab_run_history,
    lab_run_submit,
    sessions,
)


ORIGIN = "https://siem.lab.test:9443"


class LabWebTests(unittest.TestCase):
    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)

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

    def request(
        self,
        authenticated=True,
        origin=ORIGIN,
        fields=None,
        body=None,
        content_type="application/x-www-form-urlencoded",
        method="POST",
    ):
        headers = [
            (b"content-type", content_type.encode()),
        ]
        if authenticated:
            headers.append((
                b"cookie",
                f"{COOKIE}={self.token}".encode(),
            ))
        if origin is not None:
            headers.append((b"origin", origin.encode()))

        if body is None:
            if fields is None:
                fields = {
                    "scenario_id": "ssh_exact_threshold",
                    "csrf_token": lab_run_csrf(self.token),
                }
            body = urlencode(fields).encode()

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
            "path": "/ui/lab/run",
            "headers": headers,
            "query_string": b"",
        }, receive=receive)

    def submit(self, **kwargs):
        return asyncio.run(
            lab_run_submit(self.request(**kwargs), self.db)
        )

    def assert_rejected(self, status_code, **kwargs):
        with self.assertRaises(HTTPException) as error:
            self.submit(**kwargs)
        self.assertEqual(error.exception.status_code, status_code)

    def delete_run(self, run_id):
        with SessionLocal.begin() as db:
            db.execute(
                delete(LabRun).where(LabRun.id == run_id)
            )

    def test_lab_contains_experiments(self):
        response = lab_page(
            self.request(method="GET"), self.db
        )
        html = response.body.decode("utf-8")

        for scenario_id in SCENARIOS:
            self.assertIn(scenario_id, html)

        self.assertIn("Запустить эксперимент", html)
        self.assertIn(lab_run_csrf(self.token), html)

    def test_post_persists_experiment(self):
        response = self.submit()
        self.assertEqual(response.status_code, 303)

        location = response.headers["location"]
        self.assertTrue(location.startswith("/ui/lab/runs/"))
        run_id = UUID(location.rsplit("/", 1)[1])
        self.addCleanup(self.delete_run, run_id)

        with SessionLocal() as db:
            run = db.get(LabRun, run_id)
            self.assertIsNotNone(run)
            self.assertTrue(run.passed)
            self.assertEqual(run.actual_windows, 1)

    def test_unauthenticated_post(self):
        response = self.submit(authenticated=False)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/ui/login")

    def test_origin_required(self):
        for origin in (None, "https://example.com"):
            with self.subTest(origin=origin):
                self.assert_rejected(403, origin=origin)

    def test_invalid_csrf(self):
        self.assert_rejected(403, fields={
            "scenario_id": "ssh_exact_threshold",
            "csrf_token": "invalid",
        })

    def test_unknown_scenario(self):
        self.assert_rejected(422, fields={
            "scenario_id": "unknown",
            "csrf_token": lab_run_csrf(self.token),
        })

    def test_duplicate_field(self):
        self.assert_rejected(
            400,
            body=b"scenario_id=x&scenario_id=y",
        )

    def test_large_body(self):
        self.assert_rejected(413, body=b"x" * 1025)

    def test_wrong_content_type(self):
        self.assert_rejected(
            415, content_type="application/json"
        )

    def test_history_and_detail(self):
        run = save_scenario_run(
            self.db, "ssh_exact_threshold"
        )

        request = self.request(method="GET")

        history = lab_run_history(request, self.db)
        self.assertIn(
            str(run.id),
            history.body.decode("utf-8"),
        )

        detail = lab_run_detail(run.id, request, self.db)
        html = detail.body.decode("utf-8")

        self.assertIn("PASS", html)
        self.assertIn("Входные события", html)
        self.assertIn("192.0.2.10", html)

    def test_missing_experiment(self):
        with self.assertRaises(HTTPException) as error:
            lab_run_detail(
                uuid4(), self.request(method="GET"), self.db
            )
        self.assertEqual(error.exception.status_code, 404)

    def test_history_requires_auth(self):
        request = self.request(
            authenticated=False, method="GET"
        )

        history = lab_run_history(request, self.db)
        detail = lab_run_detail(uuid4(), request, self.db)

        for response in (history, detail):
            self.assertEqual(response.status_code, 303)
            self.assertEqual(
                response.headers["location"], "/ui/login"
            )
