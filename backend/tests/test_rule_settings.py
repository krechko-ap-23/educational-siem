import unittest
from unittest.mock import patch

from sqlalchemy import func, select, text

from app.database import SessionLocal
from app.models import AuditLog, RuleSetting
from app.rule_catalog import RULES_BY_ID
from app.rule_settings import (
    disabled_rule_ids,
    get_rule_states,
    get_rule_parameters,
    set_rule_parameters,
    is_rule_enabled,
    set_rule_enabled,
)


RULE_ID = "ssh_failed_login_v1"


class RuleSettingsTests(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)

        for table in ("rule_settings", "audit_logs"):
            self.db.execute(text(
                f"CREATE TEMP TABLE {table} "
                f"(LIKE public.{table} INCLUDING ALL) "
                "ON COMMIT DROP"
            ))

    def audit_count(self):
        return self.db.scalar(
            select(func.count()).select_from(AuditLog)
        )

    def test_default_enabled(self):
        states = get_rule_states(self.db)
        self.assertEqual(set(states), set(RULES_BY_ID))
        self.assertTrue(all(states.values()))

    def test_disable_rule(self):
        changed = set_rule_enabled(self.db, RULE_ID, False)

        self.assertTrue(changed)
        self.assertFalse(is_rule_enabled(self.db, RULE_ID))
        self.assertIn(RULE_ID, disabled_rule_ids(self.db))

    def test_enable_rule_again(self):
        set_rule_enabled(self.db, RULE_ID, False)
        set_rule_enabled(self.db, RULE_ID, True)

        self.assertTrue(is_rule_enabled(self.db, RULE_ID))
        self.assertNotIn(RULE_ID, disabled_rule_ids(self.db))
        self.assertEqual(self.audit_count(), 2)

    def test_unchanged_state(self):
        changed = set_rule_enabled(self.db, RULE_ID, True)

        self.assertFalse(changed)
        self.assertEqual(self.audit_count(), 0)
        self.assertIsNone(self.db.get(RuleSetting, RULE_ID))

    def test_audit_record(self):
        set_rule_enabled(self.db, RULE_ID, False)

        entry = self.db.scalar(select(AuditLog))

        self.assertEqual(entry.action, "rule.state")
        self.assertEqual(entry.target_id, RULE_ID)
        self.assertTrue(entry.details["previous_enabled"])
        self.assertFalse(entry.details["new_enabled"])

    def test_unknown_rule(self):
        with self.assertRaises(ValueError):
            set_rule_enabled(self.db, "unknown_rule", False)

    def test_invalid_state(self):
        with self.assertRaises(ValueError):
            set_rule_enabled(self.db, RULE_ID, "false")

    def test_rollback_on_audit_failure(self):
        with self.assertRaises(RuntimeError):
            with self.db.begin_nested():
                with patch(
                    "app.rule_settings.append_audit",
                    side_effect=RuntimeError("Audit failure"),
                ):
                    set_rule_enabled(self.db, RULE_ID, False)

        self.assertTrue(is_rule_enabled(self.db, RULE_ID))
        self.assertEqual(self.audit_count(), 0)

    def test_default_parameters(self):
        self.assertEqual(
            get_rule_parameters(self.db, RULE_ID),
            {"threshold": 5, "window_seconds": 120},
        )

    def test_custom_parameters(self):
        self.assertTrue(
            set_rule_parameters(self.db, RULE_ID, 8, 180)
        )
        self.assertEqual(
            get_rule_parameters(self.db, RULE_ID),
            {"threshold": 8, "window_seconds": 180},
        )

    def test_parameters_preserve_disabled_state(self):
        set_rule_enabled(self.db, RULE_ID, False)
        set_rule_parameters(self.db, RULE_ID, 8, 180)

        self.assertFalse(is_rule_enabled(self.db, RULE_ID))

    def test_reset_parameters(self):
        set_rule_enabled(self.db, RULE_ID, False)
        set_rule_parameters(self.db, RULE_ID, 8, 180)
        set_rule_parameters(self.db, RULE_ID, None, None)

        self.assertEqual(
            get_rule_parameters(self.db, RULE_ID),
            {"threshold": 5, "window_seconds": 120},
        )

        self.assertFalse(is_rule_enabled(self.db, RULE_ID))

        setting = self.db.get(RuleSetting, RULE_ID)

        self.assertIsNone(setting.threshold)
        self.assertIsNone(setting.window_seconds)

    def test_invalid_parameters(self):
        for threshold, seconds in (
            (None, 120),
            (5, None),
            (1, 120),
            (101, 120),
            (True, 120),
            (5, 9),
            (5, 3601),
        ):
            with self.subTest(threshold=threshold, seconds=seconds):
                with self.assertRaises(ValueError):
                    set_rule_parameters(
                        self.db, RULE_ID, threshold, seconds
                    )

    def test_unsupported_parameters(self):
        with self.assertRaises(ValueError):
            set_rule_parameters(
                self.db, "windows_user_created_v1", 5, 120
            )

    def test_parameter_audit(self):
        set_rule_parameters(self.db, RULE_ID, 8, 180)

        entry = self.db.scalar(select(AuditLog))

        self.assertEqual(entry.action, "rule.parameters")
        self.assertEqual(entry.target_id, RULE_ID)

        self.assertEqual(entry.details["previous_threshold"], 5)
        self.assertEqual(entry.details["new_threshold"], 8)
        self.assertEqual(entry.details["new_window_seconds"], 180)

    def test_unchanged_parameters(self):
        self.assertFalse(
            set_rule_parameters(self.db, RULE_ID, 5, 120)
        )

        self.assertEqual(self.audit_count(), 0)
