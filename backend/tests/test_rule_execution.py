import unittest
from unittest.mock import MagicMock, patch
from types import SimpleNamespace
from uuid import uuid4

from app import (
    correlate,
    nginx_correlate,
    ssh_real_correlate,
    windows_correlate,
    ssh_sequence_correlate,
    windows_sequence_correlate,
    docker_security_correlate,
    linux_audit_correlate,
    linux_sudo_correlate,
    nginx_security_correlate,
    windows_security_correlate,
)


class RuleExecutionTests(unittest.TestCase):

    def test_single_rule_modules_skip_disabled(self):
        for module, name, args in (
            (correlate, "run_training_rule", ()),
            (nginx_correlate, "apply_rule", ()),
            (ssh_real_correlate, "apply_rule", ()),
            (windows_correlate, "run_rule", (True,)),
        ):
            with self.subTest(module=module.__name__):
                with patch.object(
                    module, "SessionLocal"
                ) as factory, patch.object(
                    module, "is_rule_enabled", return_value=False
                ) as check:
                    db = factory.begin.return_value.__enter__.return_value

                    getattr(module, name)(*args)

                    check.assert_called_once_with(db, module.RULE_ID)
                    db.execute.assert_not_called()
                    db.add.assert_not_called()

    def test_sequence_modules_skip_disabled(self):
        for module in (
            ssh_sequence_correlate,
            windows_sequence_correlate,
        ):
            with self.subTest(module=module.__name__):
                db = MagicMock()

                with patch.object(
                    module, "is_rule_enabled", return_value=False
                ), patch.object(
                    module, "find_sequences"
                ) as finder:
                    result = module.detect(db, apply=True)

                self.assertEqual(result, ([], 0))
                finder.assert_not_called()
                db.add.assert_not_called()

    def test_group_modules_skip_disabled(self):
        for module, rule_id in (
            (
                linux_audit_correlate,
                "linux_identity_change_v1",
            ),
            (
                linux_sudo_correlate,
                "linux_sudo_root_command_v1",
            ),
            (
                nginx_security_correlate,
                "nginx_suspicious_request_v1",
            ),
        ):
            with self.subTest(module=module.__name__):
                db = MagicMock()

                with patch.object(
                    module, "disabled_rule_ids", return_value={rule_id}
                ), patch.object(
                    module,
                    "find_groups",
                    return_value=[
                        ((uuid4(), rule_id, "subject"), [])
                    ],
                ):
                    counters, created, updated = module.detect(
                        db, apply=True
                    )

                self.assertEqual(dict(counters), {})
                self.assertEqual(created, 0)
                self.assertEqual(updated, 0)
                db.add.assert_not_called()

    def test_docker_disabled(self):
        module = docker_security_correlate
        rule_id = "docker_container_destroyed_v1"
        db = MagicMock()

        with patch.object(
            module, "disabled_rule_ids", return_value={rule_id}
        ), patch.object(
            module,
            "find_groups",
            return_value=[
                (SimpleNamespace(rule_id=rule_id), [])
            ],
        ):
            counters, created, updated = module.detect(
                db, apply=True
            )

        self.assertEqual(dict(counters), {})
        self.assertEqual(created, 0)
        self.assertEqual(updated, 0)
        db.add.assert_not_called()

    def test_windows_signature_disabled(self):
        module = windows_security_correlate
        rule_id = "windows_user_created_v1"
        db = MagicMock()

        event = SimpleNamespace(
            source="windows.security",
            payload={},
        )

        db.execute.side_effect = [
            None,
            [(event, uuid4())],
        ]

        with patch.object(
            module, "disabled_rule_ids", return_value={rule_id}
        ), patch.object(
            module,
            "matching_rules",
            return_value=[SimpleNamespace(id=rule_id)],
        ), patch.object(
            module, "event_subject"
        ) as subject:
            counters, created = module.detect(db, apply=True)

        self.assertEqual(dict(counters), {})
        self.assertEqual(created, 0)
        subject.assert_not_called()
        db.add.assert_not_called()

    def test_powershell_disabled_in_both_paths(self):
        from datetime import datetime, timezone
        from app import powershell_correlate as module

        rule_id = "powershell_encoded_command_v1"
        now = datetime.now(timezone.utc)
        server_id = uuid4()

        event = SimpleNamespace(
            id=uuid4(),
            agent_id=uuid4(),
            occurred_at=now,
            received_at=now,
            source="windows.powershell",
            payload={},
        )

        process = SimpleNamespace(
            source="windows.security",
            payload={},
        )

        result = SimpleNamespace(
            status="complete",
            script_text="lab-test",
            script_path=None,
            evidence_ids=[str(event.id)],
        )

        db = MagicMock()

        db.execute.side_effect = [
            None,
            [(event, server_id)],
            [(process, server_id)],
        ]

        with patch.object(
            module, "disabled_rule_ids", return_value={rule_id}
        ), patch.object(
            module,
            "normalize_powershell_event",
            return_value={
                "event_type": "powershell_script_block",
                "synthetic": False,
                "script_block_id": "lab-block",
            },
        ), patch.object(
            module,
            "assemble_script_block",
            return_value=result,
        ), patch.object(
            module,
            "detect_powershell",
            return_value=[SimpleNamespace(rule_id=rule_id)],
        ), patch.object(
            module,
            "detect_encoded_process",
            return_value=True,
        ):
            report = module.detect(db, apply=True)

        self.assertEqual(report["created"], 0)
        self.assertEqual(report["found"], 0)
        db.add.assert_not_called()
