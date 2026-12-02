import unittest
from unittest.mock import patch

from sqlalchemy import delete, func, select

from app.audit import append_audit
from app.database import SessionLocal
from app.models import AuditLog, LabRun
from app.ui import commit_lab_run


class OperatorAuditTests(unittest.TestCase):
    def test_audit_record(self):
        with SessionLocal() as db:
            entry = append_audit(
                db,
                action="auth.login",
                actor="anonymous",
                outcome="denied",
                details={"reason": "invalid_credentials"},
            )

            db.flush()

            self.assertIsNotNone(entry.id)
            self.assertIsNotNone(entry.created_at)
            self.assertEqual(entry.outcome, "denied")

            db.rollback()

    def test_sensitive_details_rejected(self):
        with SessionLocal() as db:
            with self.assertRaises(ValueError):
                append_audit(
                    db,
                    action="auth.login",
                    details={"password": "test-secret"},
                )

    def test_unknown_action_rejected(self):
        with SessionLocal() as db:
            with self.assertRaises(ValueError):
                append_audit(db, action="unknown")

    def test_invalid_outcome_rejected(self):
        with SessionLocal() as db:
            with self.assertRaises(ValueError):
                append_audit(
                    db,
                    action="auth.login",
                    outcome="unknown",
                )

    def test_rollback_removes_audit_record(self):
        with SessionLocal() as db:
            entry = append_audit(db, action="auth.logout")
            db.flush()
            entry_id = entry.id
            db.rollback()

        with SessionLocal() as db:
            self.assertIsNone(db.get(AuditLog, entry_id))

    def test_lab_run_audit(self):
        with SessionLocal() as db:
            run_id = commit_lab_run(db, "ssh_exact_threshold")

            try:
                entry = db.scalar(
                    select(AuditLog).where(
                        AuditLog.action == "lab.run",
                        AuditLog.target_id == str(run_id),
                    )
                )

                self.assertIsNotNone(entry)
                self.assertEqual(entry.actor, "operator")
                self.assertEqual(entry.outcome, "success")
                self.assertEqual(
                    entry.details["scenario_id"],
                    "ssh_exact_threshold",
                )
                self.assertTrue(entry.details["passed"])

            finally:
                db.execute(
                    delete(AuditLog).where(
                        AuditLog.target_id == str(run_id)
                    )
                )
                db.execute(
                    delete(LabRun).where(LabRun.id == run_id)
                )
                db.commit()

    def test_lab_rollback_on_audit_failure(self):
        with SessionLocal() as db:
            before = db.scalar(
                select(func.count()).select_from(LabRun)
            )

            with patch(
                "app.ui.append_audit",
                side_effect=RuntimeError("Audit failure"),
            ):
                with self.assertRaises(RuntimeError):
                    commit_lab_run(db, "ssh_exact_threshold")

            after = db.scalar(
                select(func.count()).select_from(LabRun)
            )

            self.assertEqual(before, after)
