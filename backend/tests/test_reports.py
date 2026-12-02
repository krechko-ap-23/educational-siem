import csv
import io
import os
import unittest

from datetime import datetime, timezone
from time import monotonic
from unittest.mock import patch
from uuid import uuid4

from fastapi import Request, HTTPException
from sqlalchemy import text

from app.database import SessionLocal
from app.models import Alert, LabRun
from app.reports import safe_csv_cell, render_csv
from app.ui import (
    COOKIE,
    alerts_page,
    incident_page,
    lab_run_history,
    sessions,
)


def read_csv(content):
    return list(csv.reader(
        io.StringIO(content.decode("utf-8-sig")),
        delimiter=";",
    ))


class ReportFormatTests(unittest.TestCase):

    def test_formula_protection(self):
        for value in (
            "=1+1", "+1", "-1", "@SUM(A1)",
            "  =1", "\t=1", "\ufeff=1",
        ):
            self.assertEqual(
                safe_csv_cell(value), "'" + value
            )

    def test_normal_values(self):
        self.assertEqual(safe_csv_cell(47), "47")
        self.assertEqual(safe_csv_cell(None), "")
        self.assertEqual(
            safe_csv_cell("Учебный отчёт"),
            "Учебный отчёт",
        )

    def test_csv_escaping(self):
        value = 'Строка; "кавычки"\nПродолжение'
        content = render_csv(
            ["Поле"], [[value]]
        )
        self.assertTrue(
            content.startswith(b"\xef\xbb\xbf")
        )
        self.assertEqual(
            read_csv(content), [["Поле"], [value]]
        )


class ReportWebTests(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)

        for table in ("alerts", "lab_runs"):
            self.db.execute(text(
                f"CREATE TEMP TABLE {table} "
                f"(LIKE public.{table} INCLUDING DEFAULTS) "
                "ON COMMIT DROP"
            ))

        self.token = uuid4().hex
        sessions[self.token] = monotonic() + 60
        self.addCleanup(sessions.pop, self.token, None)

        env = patch.dict(os.environ, {
            "SIEM_UI_ORIGIN": "https://siem.lab.test:9443",
            "SIEM_UI_PASSWORD_HASH": (
                "00" * 16 + ":" + "00" * 32
            ),
        })
        env.start()
        self.addCleanup(env.stop)

        audit = patch("app.ui.audit_report")
        self.audit = audit.start()
        self.addCleanup(audit.stop)

    def request(self, authenticated=True):
        return Request({
            "type": "http",
            "method": "GET",
            "scheme": "https",
            "path": "/ui/alerts",
            "headers": [
                (b"cookie", f"{COOKIE}={self.token}".encode())
            ] if authenticated else [],
            "query_string": b"",
        })

    def add_alert(
        self, rule_id, count, synthetic=False,
    ):
        now = datetime.now(timezone.utc)

        alert = Alert(
            id=uuid4(),
            server_id=uuid4(),
            rule_id=rule_id,
            subject_key=uuid4().hex,
            synthetic=synthetic,
            status="new",
            created_at=now,
            window_start=now,
            window_end=now,
            event_count=count,
            evidence_ids=[],
        )
        self.db.add(alert)
        self.db.flush()
        return alert

    def test_alert_export_filters_and_order(self):
        high = self.add_alert(
            "ssh_failed_then_success_v1", 7
        )
        lower = self.add_alert(
            "ssh_failed_then_success_v1", 6
        )
        self.add_alert("windows_failed_login_v1", 5)
        self.add_alert(
            "ssh_failed_then_success_v1", 7, True
        )

        response = alerts_page(
            self.request(), self.db,
            page=999,
            risk="high",
            kind="collected",
            sort="risk",
            export="csv",
        )

        rows = read_csv(response.body)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[1][0], str(high.id))
        self.assertEqual(rows[2][0], str(lower.id))
        self.assertEqual(rows[1][7], "76")
        self.assertEqual(rows[2][7], "75")
        self.assertIn("T1110", rows[1][9])

        self.assertEqual(
            response.headers["cache-control"],
            "no-store",
        )

        self.audit.assert_called_once_with(
            action="report.alerts",
            details={
                "row_count": 2,
                "report_format": "csv",
            },
        )

    def test_export_limit(self):
        for _ in range(2):
            self.add_alert(
                "windows_failed_login_v1", 5
            )

        with patch("app.ui.MAX_REPORT_ROWS", 1):
            with self.assertRaises(HTTPException) as error:
                alerts_page(
                    self.request(), self.db, export="csv"
                )

        self.assertEqual(error.exception.status_code, 413)
        self.audit.assert_not_called()

    def test_lab_export(self):
        run = LabRun(
            id=uuid4(),
            scenario_id="test_case",
            rule_id="ssh_failed_login_v1",
            title="Проверка SSH",
            actor="operator",
            event_count=5,
            expected_windows=1,
            actual_windows=1,
            details={},
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(run)
        self.db.flush()

        response = lab_run_history(
            self.request(), self.db, export="csv"
        )

        rows = read_csv(response.body)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][9], "PASS")
        self.audit.assert_called_once_with(
            action="report.lab",
            details={
                "row_count": 1,
                "report_format": "csv",
            },
        )

    def test_print_report(self):
        alert = self.add_alert(
            "ssh_failed_then_success_v1", 7
        )

        response = incident_page(
            alert.id, self.request(), self.db,
            view="print",
        )

        body = response.body.decode("utf-8")

        self.assertIn("76/100", body)
        self.assertIn("T1110", body)
        self.assertIn(
            "Отчёт о расследовании инцидента", body
        )

        self.audit.assert_called_once_with(
            action="report.incident",
            target_id=alert.id,
            details={"report_format": "print"},
        )

    def test_authentication(self):
        request = self.request(False)

        responses = [
            alerts_page(
                request, self.db, export="csv"
            ),
            lab_run_history(
                request, self.db, export="csv"
            ),
            incident_page(
                uuid4(), request, self.db, view="print"
            ),
        ]

        for response in responses:
            self.assertEqual(response.status_code, 303)

        self.audit.assert_not_called()
