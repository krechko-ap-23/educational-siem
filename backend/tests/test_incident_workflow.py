import asyncio
import os
import re
import unittest
from datetime import datetime, timedelta, timezone
from time import monotonic
from unittest.mock import patch
from urllib.parse import urlencode, urlsplit
from uuid import uuid4

from fastapi import HTTPException, Request
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.database import SessionLocal, engine, get_db
from app.main import app
from app.models import Alert, AlertStatusHistory, Server
from app.ui import COOKIE, incident_status, sessions, status_csrf_token


class IncidentWorkflowTest(unittest.TestCase):
    origin = "https://localhost:9443"

    def setUp(self):
        self.token = uuid4().hex
        sessions[self.token] = monotonic() + 60
        self.addCleanup(sessions.pop, self.token, None)
        settings = patch.dict(os.environ, {
            "SIEM_UI_ORIGIN": self.origin,
            "SIEM_UI_PASSWORD_HASH": "00" * 16 + ":" + "00" * 32,
        })
        settings.start()
        self.addCleanup(settings.stop)

        with SessionLocal.begin() as db:
            server = Server(hostname=f"workflow-test-{uuid4()}")
            db.add(server)
            db.flush()
            now = datetime.now(timezone.utc)
            alert = Alert(
                rule_id="workflow_test", server_id=server.id,
                subject_key="test", synthetic=True, window_start=now,
                window_end=now, event_count=1, evidence_ids=[],
            )
            db.add(alert)
            db.flush()
            self.alert_id = alert.id

    def submit(self, previous="new", target="in_progress", **options):
        fields = {
            "previous_status": previous,
            "new_status": target,
            "csrf_token": options.get("csrf", status_csrf_token(self.token)),
        }
        if "note" in options:
            fields["closure_note"] = options["note"]
        body = urlencode(fields).encode()
        headers = [
            (b"origin", options.get("origin", self.origin).encode()),
            (b"content-type", b"application/x-www-form-urlencoded"),
        ]
        if options.get("authenticated", True):
            headers.append((b"cookie", f"{COOKIE}={self.token}".encode()))

        async def receive():
            return {"type": "http.request", "body": body}

        request = Request({"type": "http", "headers": headers}, receive)
        with SessionLocal() as db:
            return asyncio.run(incident_status(self.alert_id, request, db))

    def assert_rejected(self, expected, *args, **kwargs):
        with self.assertRaises(HTTPException) as error:
            self.submit(*args, **kwargs)
        self.assertEqual(error.exception.status_code, expected)

    def fetch_state(self):
        with SessionLocal() as db:
            status = db.get(Alert, self.alert_id).status
            history = db.scalars(
                select(AlertStatusHistory)
                .where(AlertStatusHistory.alert_id == self.alert_id)
                .order_by(AlertStatusHistory.id)
            ).all()
            return status, [
                (entry.previous_status, entry.new_status, entry.actor)
                for entry in history
            ]

    def test_auth_csrf_origin_and_invalid_transition(self):
        self.assert_rejected(401, authenticated=False)
        self.assert_rejected(403, csrf="")
        self.assert_rejected(403, csrf="other-session")
        self.assert_rejected(403, origin="https://invalid.example")
        self.assert_rejected(422, "new", "closed")
        self.assertEqual(self.fetch_state(), ("new", []))

    def test_transitions_and_stale_submission(self):
        result = self.submit()
        self.assertEqual(result.status_code, 303)
        self.assertEqual(result.headers["location"], f"/ui/alerts/{self.alert_id}")
        self.assert_rejected(409)
        self.assertEqual(self.submit("in_progress", "closed").status_code, 303)
        self.assert_rejected(422, "closed", "in_progress")
        self.assertEqual(self.fetch_state(), ("closed", [
            ("new", "in_progress", "operator"),
            ("in_progress", "closed", "operator"),
        ]))

    def test_closure_note_is_validated_and_saved_in_history(self):
        self.assert_rejected(422, note="Заметка до закрытия")
        self.assertEqual(self.fetch_state(), ("new", []))
        self.submit()
        self.assert_rejected(422, "in_progress", "closed", note="я" * 501)
        self.assertEqual(self.fetch_state(), ("in_progress", [
            ("new", "in_progress", "operator"),
        ]))
        result = self.submit("in_progress", "closed", note="  Проверены пять событий 4625.  ")
        self.assertEqual(result.status_code, 303)
        with SessionLocal() as db:
            note = db.scalar(
                select(AlertStatusHistory.closure_note)
                .where(AlertStatusHistory.alert_id == self.alert_id,
                       AlertStatusHistory.new_status == "closed")
            )
            self.assertEqual(note, "Проверены пять событий 4625.")

    def test_history_cannot_be_modified_or_removed(self):
        self.submit()
        for statement in (
            "UPDATE alert_status_history SET actor = 'other' WHERE alert_id = :id",
            "DELETE FROM alert_status_history WHERE alert_id = :id",
        ):
            with self.subTest(statement=statement), SessionLocal() as db:
                with self.assertRaisesRegex(DBAPIError, "history is append-only"):
                    db.execute(text(statement), {"id": self.alert_id})
        self.assertEqual(self.fetch_state(), ("in_progress", [
            ("new", "in_progress", "operator"),
        ]))



class OverviewStatusFilterTest(unittest.TestCase):
    def test_counts_link_to_a_list_filtered_by_current_status(self):
        token = uuid4().hex
        sessions[token] = monotonic() + 60
        self.addCleanup(sessions.pop, token, None)
        settings = patch.dict(os.environ, {
            "SIEM_UI_ORIGIN": "https://localhost:9443",
            "SIEM_UI_PASSWORD_HASH": "00" * 16 + ":" + "00" * 32,
        })
        settings.start()
        self.addCleanup(settings.stop)

        with SessionLocal() as db:
            db.execute(text(
                "CREATE TEMP TABLE alerts (LIKE public.alerts INCLUDING DEFAULTS) ON COMMIT DROP"
            ))
            db.execute(text(
                "CREATE TEMP TABLE events (LIKE public.events INCLUDING DEFAULTS) ON COMMIT DROP"
            ))
            now = datetime.now(timezone.utc)
            for rule, status in [
                ("test_new_one", "new"),
                ("test_new_two", "new"),
                ("test_closed", "closed"),
            ]:
                db.add(Alert(
                    rule_id=rule, status=status, server_id=uuid4(),
                    subject_key="overview-test", synthetic=rule != "test_new_one",
                    window_start=now, window_end=now, event_count=1,
                    evidence_ids=[],
                ))
            db.flush()

            with patch.dict(app.dependency_overrides, {get_db: lambda: db}):
                overview = asyncio.run(self.get("/ui", token))
                self.assertRegex(overview, r'href="/ui/alerts\?status=new">\s*Новые\s*<strong>2</strong>')
                self.assertRegex(overview, r'href="/ui/alerts\?status=in_progress">\s*В работе\s*<strong>0</strong>')
                closed_link = re.search(
                    r'href="(/ui/alerts\?status=closed)">\s*Закрытые\s*<strong>1</strong>',
                    overview,
                )
                self.assertIsNotNone(closed_link)

                closed_alerts = asyncio.run(self.get(closed_link.group(1), token))
                self.assertIn("test_closed", closed_alerts)
                self.assertNotIn("test_new_one", closed_alerts)
                self.assertNotIn("test_new_two", closed_alerts)

                lab = asyncio.run(self.get("/ui/lab", token))
                self.assertNotIn("test_new_one", lab)
                lab_link = re.search(
                    r'href="(/ui/alerts/[0-9a-f-]+\?from_lab=1)">test_closed</a>', lab,
                )
                self.assertIsNotNone(lab_link)
                lab_incident = asyncio.run(self.get(lab_link.group(1), token))
                self.assertIn('href="/ui/lab">← Вернуться в лабораторию', lab_incident)

                for number in range(20):
                    db.add(Alert(
                        rule_id=f"test_page_{number:02}", status="closed", server_id=uuid4(),
                        subject_key="overview-test", synthetic=True,
                        window_start=now, window_end=now, event_count=1,
                        evidence_ids=[], created_at=now + timedelta(seconds=number + 1),
                    ))
                db.flush()

                first_page = asyncio.run(self.get(closed_link.group(1), token))
                self.assertEqual(len(set(re.findall(r"test_page_[0-9]{2}", first_page))), 20)
                self.assertNotIn("test_closed", first_page)
                next_page = re.search(r'href="(/ui/alerts\?status=closed&amp;page=2)">Далее', first_page)
                self.assertIsNotNone(next_page)

                second_page = asyncio.run(self.get(next_page.group(1).replace("&amp;", "&"), token))
                self.assertIn("test_closed", second_page)
                self.assertNotRegex(second_page, r"test_page_[0-9]{2}")
                self.assertNotIn("test_new_one", second_page)
                self.assertIn('href="/ui/alerts?status=closed">Назад', second_page)
                self.assertNotIn(">Далее</a>", second_page)
                incident_link = re.search(
                    r'href="(/ui/alerts/[0-9a-f-]+\?status=closed&amp;page=2)"',
                    second_page,
                )
                self.assertIsNotNone(incident_link)
                incident = asyncio.run(self.get(incident_link.group(1).replace("&amp;", "&"), token))
                return_link = re.search(
                    r'href="(/ui/alerts\?status=closed&amp;page=2)"', incident,
                )
                self.assertIsNotNone(return_link)
                returned = asyncio.run(self.get(return_link.group(1).replace("&amp;", "&"), token))
                self.assertIn("test_closed", returned)
                self.assertIn("Страница 2", returned)

                search = asyncio.run(self.get("/ui/alerts?status=closed&q=TEST_CLOSED", token))
                self.assertIn("test_closed", search)
                self.assertNotIn("test_new_one", search)
                self.assertNotRegex(search, r"test_page_[0-9]{2}")
                self.assertIn('href="/ui/alerts?status=closed">Очистить поиск', search)
                incident_link = re.search(
                    r'href="(/ui/alerts/[0-9a-f-]+\?status=closed&amp;q=TEST_CLOSED)"',
                    search,
                )
                self.assertIsNotNone(incident_link)
                incident = asyncio.run(self.get(incident_link.group(1).replace("&amp;", "&"), token))
                self.assertIn('href="/ui/alerts?status=closed&amp;q=TEST_CLOSED"', incident)

                literal = asyncio.run(self.get("/ui/alerts?q=%25", token))
                self.assertIn("По запросу ничего не найдено", literal)

    def test_new_soc_sections_require_login_and_render_after_login(self):
        token = uuid4().hex
        sessions[token] = monotonic() + 60
        self.addCleanup(sessions.pop, token, None)
        settings = patch.dict(os.environ, {
            "SIEM_UI_ORIGIN": "https://localhost:9443",
            "SIEM_UI_PASSWORD_HASH": "00" * 16 + ":" + "00" * 32,
        })
        settings.start()
        self.addCleanup(settings.stop)

        for url, heading in (
            ("/ui/events", "Журнал событий"),
            ("/ui/sources", "Источники"),
            ("/ui/rules", "Правила обнаружения"),
            ("/ui/lab", "Лаборатория"),
            (f"/ui/events/{uuid4()}", None),
        ):
            with self.subTest(url=url):
                asyncio.run(self.get(url, expected_status=303, expected_location="/ui/login"))
                if heading is not None:
                    body = asyncio.run(self.get(url, token))
                    self.assertRegex(body, rf"<h1[^>]*>\s*{heading}\s*</h1>")
                else:
                    asyncio.run(self.get(url, token, expected_status=404))

    async def get(self, url, token=None, *, expected_status=200, expected_location=None):
        target = urlsplit(url)
        messages = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            messages.append(message)

        await app({
            "type": "http",
            "method": "GET",
            "scheme": "https",
            "path": target.path,
            "query_string": target.query.encode(),
            "headers": [(b"cookie", f"{COOKIE}={token}".encode())] if token else [],
        }, receive, send)
        self.assertEqual(messages[0]["status"], expected_status)
        if expected_location is not None:
            location = dict(messages[0]["headers"]).get(b"location")
            self.assertEqual(location, expected_location.encode())
        return b"".join(
            message.get("body", b"") for message in messages[1:]
        ).decode("utf-8")


def tearDownModule():
    engine.dispose()
