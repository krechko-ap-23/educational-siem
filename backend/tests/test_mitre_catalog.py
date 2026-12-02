import re
import unittest

from app.rule_catalog import ALL_RULES, RULES_BY_ID
from app.mitre_catalog import (
    ATTACK_VERSION,
    TACTICS,
    TECHNIQUES,
    RULE_MAPPINGS,
    UNMAPPED_REASONS,
    get_attack_mappings,
    build_attack_coverage,
)


class MitreCatalogTests(unittest.TestCase):

    def test_complete_rule_catalog(self):
        self.assertEqual(
            set(RULE_MAPPINGS) | set(UNMAPPED_REASONS),
            set(RULES_BY_ID),
        )

        self.assertFalse(
            set(RULE_MAPPINGS) & set(UNMAPPED_REASONS)
        )

    def test_mapping_metadata(self):
        for rule_id, mappings in RULE_MAPPINGS.items():
            pairs = set()

            for item in mappings:
                with self.subTest(
                    rule=rule_id,
                    technique=item.technique_id,
                ):
                    self.assertIn(
                        item.technique_id, TECHNIQUES
                    )

                    self.assertIn(
                        item.tactic_id, TACTICS
                    )

                    self.assertIn(
                        item.tactic_id,
                        TECHNIQUES[item.technique_id][1],
                    )

                    self.assertIn(
                        item.basis,
                        {"signal", "context"},
                    )

                    self.assertTrue(item.note)

                    self.assertRegex(
                        item.technique_id,
                        r"^T[0-9]{4}(\.[0-9]{3})?$",
                    )

                    pair = (
                        item.technique_id,
                        item.tactic_id,
                    )

                    self.assertNotIn(pair, pairs)
                    pairs.add(pair)

    def test_current_windows_log_clear_technique(self):
        items = get_attack_mappings(
            "windows_audit_log_cleared_v1"
        )

        self.assertEqual(
            items[0].technique_id,
            "T1685.005",
        )

        self.assertEqual(
            items[0].tactic_id,
            "TA0112",
        )

        self.assertEqual(
            items[0].technique_url,
            "https://attack.mitre.org/techniques/T1685/005/",
        )

    def test_threshold_authentication_mapping(self):
        for rule_id in (
            "ssh_failed_login_v1",
            "ssh_real_failed_login_v1",
            "windows_failed_login_v1",
        ):
            self.assertEqual(
                get_attack_mappings(rule_id)[0].technique_id,
                "T1110",
            )

    def test_generic_operational_event_not_mapped(self):
        self.assertEqual(
            get_attack_mappings(
                "nginx_http_5xx_burst_v1"
            ),
            (),
        )

        self.assertEqual(
            get_attack_mappings(
                "docker_container_abnormal_exit_v1"
            ),
            (),
        )

    def test_rule_property(self):
        rule = RULES_BY_ID[
            "windows_user_created_v1"
        ]

        self.assertEqual(
            rule.attack_mappings[0].technique_id,
            "T1136",
        )

    def test_unknown_rule(self):
        self.assertEqual(
            get_attack_mappings("unknown-rule"),
            (),
        )

    def test_coverage_counts(self):
        result = build_attack_coverage(ALL_RULES)

        self.assertEqual(result["total_rules"], 38)
        self.assertEqual(result["mapped_rules"], 24)
        self.assertEqual(result["unmapped_rules"], 14)
        self.assertEqual(result["technique_count"], 19)
        self.assertEqual(result["tactic_count"], 10)
        self.assertEqual(result["total_tactics"], 15)

        self.assertEqual(
            result["active_real_rules"], 23
        )

    def test_disabled_rules_preserve_metadata(self):
        result = build_attack_coverage(
            ALL_RULES,
            {
                "ssh_real_failed_login_v1": False,
                "ssh_failed_login_v1": False,
            },
        )

        self.assertEqual(result["mapped_rules"], 24)
        self.assertEqual(
            result["active_real_rules"], 22
        )

    def test_version(self):
        self.assertEqual(ATTACK_VERSION, "20.1")
        self.assertEqual(
            TACTICS["TA0112"][0],
            "Defense Impairment",
        )
