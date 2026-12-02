import os
import unittest

from time import monotonic
from unittest.mock import MagicMock, patch
from uuid import uuid4

from fastapi import HTTPException, Request

from app.rule_catalog import RULES_BY_ID
from app.ui import (
    COOKIE,
    sessions,
    templates,
    mitre_page,
)


class MitreWebTests(unittest.TestCase):

    def setUp(self):
        self.db = MagicMock()
        self.token = uuid4().hex

        sessions[self.token] = monotonic() + 60

        self.addCleanup(
            sessions.pop, self.token, None
        )

        env = patch.dict(os.environ, {
            "SIEM_UI_ORIGIN": "https://siem.lab.test:9443",
            "SIEM_UI_PASSWORD_HASH": (
                "00" * 16 + ":" + "00" * 32
            ),
        })

        env.start()
        self.addCleanup(env.stop)

    def request(self, authenticated=True):
        headers = []

        if authenticated:
            headers.append((
                b"cookie",
                f"{COOKIE}={self.token}".encode(),
            ))

        return Request({
            "type": "http",
            "method": "GET",
            "scheme": "https",
            "path": "/ui/mitre",
            "headers": headers,
            "query_string": b"",
        })

    def render(self, states=None, **filters):
        with patch(
            "app.ui.get_rule_states",
            return_value=states or {},
        ):
            return mitre_page(
                self.request(),
                db=self.db,
                **filters,
            )

    def test_authentication(self):
        response = mitre_page(
            self.request(False),
            db=self.db,
        )

        self.assertEqual(response.status_code, 303)
        self.assertEqual(
            response.headers["location"],
            "/ui/login",
        )

    def test_global_statistics(self):
        response = self.render()

        coverage = response.context["coverage"]

        self.assertEqual(coverage["mapped_rules"], 24)
        self.assertEqual(coverage["technique_count"], 19)
        self.assertEqual(coverage["tactic_count"], 10)

        self.assertEqual(
            len(response.context["rows"]), 38
        )

    def test_tactic_filter(self):
        response = self.render(tactic="TA0112")

        rows = response.context["rows"]

        self.assertTrue(rows)

        self.assertTrue(all(
            item.tactic_id == "TA0112"
            for row in rows
            for item in row["mappings"]
        ))

    def test_technique_filter(self):
        response = self.render(technique="T1110")

        self.assertEqual(
            len(response.context["rows"]), 4
        )

    def test_combined_filter_same_mapping(self):
        response = self.render(
            tactic="TA0001",
            technique="T1110",
        )

        self.assertEqual(
            response.context["rows"], []
        )

    def test_active_rules_exclude_training(self):
        response = self.render(
            states={
                "ssh_real_failed_login_v1": False
            },
            state="active",
        )

        rows = response.context["rows"]

        self.assertEqual(len(rows), 22)

        self.assertTrue(all(
            row["enabled"] and not row["training"]
            for row in rows
        ))

    def test_disabled_rules(self):
        response = self.render(
            states={
                "ssh_real_failed_login_v1": False
            },
            state="disabled",
        )

        rows = response.context["rows"]

        self.assertEqual(len(rows), 1)

        self.assertFalse(rows[0]["enabled"])

    def test_training_rules(self):
        response = self.render(state="training")

        self.assertEqual(
            len(response.context["rows"]), 1
        )

        self.assertTrue(
            response.context["rows"][0]["training"]
        )

    def test_unmapped_rules(self):
        response = self.render(state="unmapped")

        rows = response.context["rows"]

        self.assertEqual(len(rows), 14)

        self.assertTrue(all(
            not row["mappings"] for row in rows
        ))

    def test_search(self):
        response = self.render(q="Brute Force")

        self.assertEqual(
            len(response.context["rows"]), 4
        )

    def test_invalid_filters(self):
        for filters in (
            {"tactic": "TA9999"},
            {"technique": "T9999"},
        ):
            with self.subTest(filters=filters):
                with self.assertRaises(
                    HTTPException
                ) as ctx:
                    self.render(**filters)

                self.assertEqual(
                    ctx.exception.status_code, 422
                )

    def test_rule_mapping_template(self):
        template = templates.env.get_template(
            "mitre_rule.html"
        )

        result = template.render(
            attack_rule=RULES_BY_ID[
                "windows_audit_log_cleared_v1"
            ]
        )

        self.assertIn("T1685.005", result)

        self.assertIn(
            "https://attack.mitre.org/techniques/T1685/005/",
            result,
        )
