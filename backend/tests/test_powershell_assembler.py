import unittest
from types import SimpleNamespace

from app.powershell_assembler import assemble_script_block


BLOCK_ID = "12345678-1234-1234-1234-123456789abc"


def event(number, total, text, agent="agent-1", uid=None):
    return SimpleNamespace(
        id=uid or f"event-{number}",
        agent_id=agent,
        source="windows.powershell",
        payload={
            "event_id": 4104,
            "provider": "Microsoft-Windows-PowerShell",
            "log_name":
                "Microsoft-Windows-PowerShell/Operational",
            "synthetic": False,
            "event_data": {
                "ScriptBlockId": BLOCK_ID,
                "MessageNumber": str(number),
                "MessageTotal": str(total),
                "ScriptBlockText": text,
                "Path": "",
            },
        },
    )


class AssemblerTests(unittest.TestCase):

    def test_single_fragment(self):
        result = assemble_script_block([
            event(1, 1, "Get-Date")
        ])

        self.assertEqual(result.status, "complete")
        self.assertEqual(result.script_text, "Get-Date")

    def test_out_of_order(self):
        result = assemble_script_block([
            event(3, 3, "C"),
            event(1, 3, "A"),
            event(2, 3, "B"),
        ])

        self.assertEqual(result.script_text, "ABC")

    def test_numeric_order(self):
        events = [
            event(i, 16, f"{i};")
            for i in range(16, 0, -1)
        ]

        result = assemble_script_block(events)

        self.assertEqual(result.status, "complete")
        self.assertEqual(
            result.script_text,
            "".join(f"{i};" for i in range(1, 17)),
        )

    def test_missing_fragment(self):
        result = assemble_script_block([
            event(1, 3, "A"),
            event(3, 3, "C"),
        ])

        self.assertEqual(result.status, "incomplete")
        self.assertIsNone(result.script_text)

    def test_duplicate(self):
        result = assemble_script_block([
            event(1, 2, "A"),
            event(1, 2, "A", uid="duplicate"),
            event(2, 2, "B"),
        ])

        self.assertEqual(result.script_text, "AB")
        self.assertEqual(len(result.evidence_ids), 2)

    def test_conflicting_duplicate(self):
        result = assemble_script_block([
            event(1, 2, "A"),
            event(1, 2, "B"),
        ])

        self.assertEqual(result.status, "conflict")

    def test_different_agents(self):
        result = assemble_script_block([
            event(1, 2, "A", agent="agent-1"),
            event(2, 2, "B", agent="agent-2"),
        ])

        self.assertEqual(result.status, "conflict")

    def test_different_totals(self):
        result = assemble_script_block([
            event(1, 2, "A"),
            event(2, 3, "B"),
        ])

        self.assertEqual(result.status, "conflict")

    def test_invalid_number(self):
        result = assemble_script_block([
            event(3, 2, "A")
        ])

        self.assertEqual(result.status, "invalid")

    def test_empty(self):
        self.assertEqual(
            assemble_script_block([]).status,
            "empty",
        )

    def test_synthetic_rejected(self):
        item = event(1, 1, "Test")
        item.payload["synthetic"] = True

        self.assertEqual(
            assemble_script_block([item]).status,
            "invalid",
        )

    def test_evidence_order(self):
        result = assemble_script_block([
            event(2, 2, "B"),
            event(1, 2, "A"),
        ])

        self.assertEqual(
            result.evidence_ids,
            ("event-1", "event-2"),
        )

    def test_fragment_limit(self):
        result = assemble_script_block([
            event(1, 1025, "A")
        ])

        self.assertEqual(result.status, "invalid")

    def test_split_secret_redacted(self):
        token = "siem_agent_" + "X" * 43

        result = assemble_script_block([
            event(1, 2, token[:20]),
            event(2, 2, token[20:]),
        ])

        self.assertEqual(result.status, "complete")
        self.assertNotIn(token, result.script_text)
        self.assertIn("[REDACTED]", result.script_text)


if __name__ == "__main__":
    unittest.main()
