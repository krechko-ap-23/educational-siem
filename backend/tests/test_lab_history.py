import unittest
from unittest.mock import patch

from sqlalchemy import func, select

from app.database import SessionLocal
from app.lab_runner import run_scenario, save_scenario_run
from app.models import Alert, Event, LabRun


class LabHistoryTests(unittest.TestCase):
    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)

    def count(self, model):
        return self.db.scalar(
            select(func.count()).select_from(model)
        )

    def test_save_successful_run(self):
        run = save_scenario_run(
            self.db, "ssh_exact_threshold"
        )

        run_id = run.id
        self.db.expire_all()

        saved = self.db.get(LabRun, run_id)

        self.assertIsNotNone(saved)
        self.assertTrue(saved.passed)
        self.assertEqual(saved.actor, "operator")
        self.assertEqual(saved.event_count, 5)
        self.assertEqual(saved.expected_windows, 1)
        self.assertEqual(saved.actual_windows, 1)
        self.assertEqual(len(saved.details["events"]), 5)
        self.assertEqual(len(saved.details["windows"]), 1)
        self.assertIsNotNone(saved.created_at)

    def test_save_negative_scenario(self):
        run = save_scenario_run(
            self.db, "ssh_below_threshold"
        )

        self.assertTrue(run.passed)
        self.assertEqual(run.actual_windows, 0)
        self.assertEqual(run.details["windows"], [])

    def test_failed_result_is_retained(self):
        result = run_scenario(
            self.db, "ssh_exact_threshold"
        )
        result["actual_windows"] = 0
        result["windows"] = []
        result["passed"] = False

        with patch(
            "app.lab_runner.run_scenario",
            return_value=result,
        ):
            run = save_scenario_run(
                self.db, "ssh_exact_threshold"
            )

        self.assertFalse(run.passed)
        self.assertEqual(run.expected_windows, 1)
        self.assertEqual(run.actual_windows, 0)

    def test_repeated_runs_have_different_ids(self):
        first = save_scenario_run(
            self.db, "ssh_exact_threshold"
        )
        second = save_scenario_run(
            self.db, "ssh_exact_threshold"
        )

        self.assertNotEqual(first.id, second.id)

    def test_live_tables_are_unchanged(self):
        before_events = self.count(Event)
        before_alerts = self.count(Alert)

        save_scenario_run(
            self.db, "ssh_exact_threshold"
        )

        self.assertEqual(self.count(Event), before_events)
        self.assertEqual(self.count(Alert), before_alerts)

    def test_invalid_scenario_creates_no_history(self):
        before = self.count(LabRun)

        with self.assertRaises(KeyError):
            save_scenario_run(self.db, "unknown")

        self.assertEqual(self.count(LabRun), before)
