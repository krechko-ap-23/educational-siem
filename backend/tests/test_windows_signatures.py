import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

from app.rule_catalog import (
    ALL_RULES,
    WINDOWS_SIGNATURES,
)
from app.windows_security_correlate import (
    matching_rules,
    event_subject,
)


class WindowsSignatureTests(unittest.TestCase):

    def payload(self, rule):
        if rule.source == "windows.system":
            channel = "System"
            provider = "Service Control Manager"

        else:
            channel = "Security"

            if rule.event_id in (1100, 1101, 1102):
                provider = "Microsoft-Windows-Eventlog"
            else:
                provider = "Microsoft-Windows-Security-Auditing"

        return {
            "event_id": rule.event_id,
            "log_name": channel,
            "provider": provider,
            "record_id": 100,
            "event_data": {
                "TargetSid": rule.group_sid or "S-1-5-21-1000",
            },
            "synthetic": False,
        }

    def test_catalog_contains_required_rules(self):
        required = {
            "ssh_failed_login_v1",
            "ssh_real_failed_login_v1",
            "windows_failed_login_v1",
            "nginx_http_404_burst_v1",
            "windows_user_created_then_admin_v1",
        }

        required.update(
            rule.id for rule in WINDOWS_SIGNATURES
        )

        actual = {rule.id for rule in ALL_RULES}

        self.assertTrue(required.issubset(actual))

    def test_rule_ids_are_unique(self):
        ids = [rule.id for rule in ALL_RULES]

        self.assertEqual(
            len(ids),
            len(set(ids)),
        )

    def test_all_ten_signatures(self):
        for rule in WINDOWS_SIGNATURES:
            with self.subTest(rule=rule.id):
                result = matching_rules(
                    rule.source,
                    self.payload(rule),
                )

                self.assertEqual(result, [rule])

    def test_synthetic_events_excluded(self):
        for rule in WINDOWS_SIGNATURES:
            payload = self.payload(rule)
            payload["synthetic"] = True

            self.assertEqual(
                matching_rules(rule.source, payload),
                [],
            )

    def test_missing_synthetic_flag_excluded(self):
        rule = WINDOWS_SIGNATURES[0]
        payload = self.payload(rule)

        del payload["synthetic"]

        self.assertEqual(
            matching_rules(rule.source, payload),
            [],
        )

    def test_wrong_provider_excluded(self):
        rule = WINDOWS_SIGNATURES[0]
        payload = self.payload(rule)

        payload["provider"] = "UnknownProvider"

        self.assertEqual(
            matching_rules(rule.source, payload),
            [],
        )

    def test_wrong_channel_excluded(self):
        rule = WINDOWS_SIGNATURES[0]
        payload = self.payload(rule)

        payload["log_name"] = "Application"

        self.assertEqual(
            matching_rules(rule.source, payload),
            [],
        )

    def test_wrong_source_excluded(self):
        rule = WINDOWS_SIGNATURES[0]

        self.assertEqual(
            matching_rules(
                "linux.journald",
                self.payload(rule),
            ),
            [],
        )

    def test_other_group_does_not_trigger(self):
        rule = next(
            r for r in WINDOWS_SIGNATURES
            if r.event_id == 4732
        )

        payload = self.payload(rule)
        payload["event_data"]["TargetSid"] = (
            "S-1-5-32-545"
        )

        self.assertEqual(
            matching_rules(rule.source, payload),
            [],
        )

    def test_admin_group_language_independent(self):
        rule = next(
            r for r in WINDOWS_SIGNATURES
            if r.event_id == 4732
        )

        for group_name in (
            "Administrators",
            "Администраторы",
            "Administratoren",
        ):
            payload = self.payload(rule)

            payload["event_data"]["TargetUserName"] = (
                group_name
            )

            self.assertEqual(
                matching_rules(rule.source, payload),
                [rule],
            )

    def test_forged_event_type_does_not_trigger(self):
        rule = WINDOWS_SIGNATURES[0]
        payload = self.payload(rule)

        payload["event_id"] = 99999
        payload["event_type"] = rule.event_type

        self.assertEqual(
            matching_rules(rule.source, payload),
            [],
        )

    def test_duplicate_record_has_same_subject(self):
        agent = uuid4()
        occurred = datetime.now(timezone.utc)

        first = SimpleNamespace(
            id=uuid4(),
            agent_id=agent,
            occurred_at=occurred,
            payload={
                "record_id": 100,
                "log_name": "Security",
            },
        )

        second = SimpleNamespace(
            id=uuid4(),
            agent_id=agent,
            occurred_at=occurred,
            payload=first.payload.copy(),
        )

        self.assertEqual(
            event_subject(first),
            event_subject(second),
        )

    def test_different_agents_have_different_subjects(self):
        occurred = datetime.now(timezone.utc)

        first = SimpleNamespace(
            id=uuid4(),
            agent_id=uuid4(),
            occurred_at=occurred,
            payload={
                "record_id": 100,
                "log_name": "Security",
            },
        )

        second = SimpleNamespace(
            id=uuid4(),
            agent_id=uuid4(),
            occurred_at=occurred,
            payload=first.payload.copy(),
        )

        self.assertNotEqual(
            event_subject(first),
            event_subject(second),
        )

    def test_reused_record_id_at_new_time_is_distinct(self):
        from datetime import timedelta

        agent = uuid4()
        occurred = datetime.now(timezone.utc)

        first = SimpleNamespace(
            id=uuid4(),
            agent_id=agent,
            occurred_at=occurred,
            payload={
                "record_id": 100,
                "log_name": "Security",
            },
        )

        second = SimpleNamespace(
            id=uuid4(),
            agent_id=agent,
            occurred_at=occurred + timedelta(days=1),
            payload=first.payload.copy(),
        )

        self.assertNotEqual(
            event_subject(first),
            event_subject(second),
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
