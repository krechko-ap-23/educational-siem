import unittest
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select, text

from app.database import SessionLocal
from app.models import Agent, Server, Event, Alert
from app.powershell_correlate import detect


class PowerShellCorrelationTests(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()

        self.addCleanup(self.db.close)
        self.addCleanup(self.db.rollback)

        database = self.db.scalar(
            text("SELECT current_database()")
        )

        if database != "siem_windows_test":
            raise RuntimeError(
                "Tests require siem_windows_test"
            )

        self.servers = [
            Server(
                hostname="powershell-test-" + uuid4().hex
            )
            for _ in range(2)
        ]

        self.db.add_all(self.servers)
        self.db.flush()

        self.agents = [
            Agent(
                server_id=self.servers[0].id,
                name="powershell-test-agent-1",
            ),
            Agent(
                server_id=self.servers[0].id,
                name="powershell-test-agent-2",
            ),
            Agent(
                server_id=self.servers[1].id,
                name="powershell-test-agent-3",
            ),
        ]

        self.db.add_all(self.agents)
        self.db.flush()

        self.now = datetime.now(timezone.utc)
        self.block_id = str(uuid4())
        self.record = 0

    def add_event(
        self,
        script,
        number=1,
        total=1,
        agent=0,
        block_id=None,
        offset=0,
        received_offset=None,
        synthetic=False,
        provider="Microsoft-Windows-PowerShell",
        channel="Microsoft-Windows-PowerShell/Operational",
    ):
        self.record += 1

        event = Event(
            agent_id=self.agents[agent].id,
            source="windows.powershell",
            severity="warning",
            message="Controlled PowerShell correlation test",
            occurred_at=self.now + timedelta(
                seconds=offset
            ),
            received_at=self.now + timedelta(
                seconds=(
                    offset
                    if received_offset is None
                    else received_offset
                )
            ),
            payload={
                "event_id": 4104,
                "record_id": self.record,
                "provider": provider,
                "log_name": channel,
                "synthetic": synthetic,
                "event_data": {
                    "ScriptBlockId":
                        block_id or self.block_id,
                    "MessageNumber": str(number),
                    "MessageTotal": str(total),
                    "ScriptBlockText": script,
                    "Path": "",
                },
            },
        )

        self.db.add(event)
        self.db.flush()

        return event

    def run_detection(self, apply=True, since=None):
        return detect(
            self.db,
            since=since,
            apply=apply,
            server_id=self.servers[0].id,
        )

    def alerts(self):
        return self.db.scalars(
            select(Alert).where(
                Alert.server_id == self.servers[0].id,
                Alert.rule_id.like("powershell_%"),
            )
        ).all()

    def alert_rules(self):
        return {
            alert.rule_id for alert in self.alerts()
        }

    def assert_rule(self, script, rule_id):
        self.add_event(script)
        self.run_detection()
        self.assertIn(rule_id, self.alert_rules())

    def test_benign_script(self):
        self.add_event("Get-Date; Get-Service")

        result = self.run_detection()

        self.assertEqual(result["created"], 0)
        self.assertEqual(self.alerts(), [])

    def test_collector_post(self):
        self.add_event(
            "Invoke-RestMethod -Uri $url -Method POST"
        )

        self.assertEqual(
            self.run_detection()["created"], 0
        )

    def test_encoded_command(self):
        self.assert_rule(
            "powershell.exe -EncodedCommand TEST",
            "powershell_encoded_command_v1",
        )

    def test_download(self):
        self.assert_rule(
            "Invoke-WebRequest -OutFile test.txt",
            "powershell_download_v1",
        )

    def test_defender_indicator(self):
        self.assert_rule(
            "Set-MpPreference -DisableRealtimeMonitoring",
            "powershell_defender_tamper_v1",
        )

    def test_logging_indicator(self):
        self.assert_rule(
            "Set-ItemProperty -Name EnableScriptBlockLogging",
            "powershell_logging_tamper_v1",
        )

    def test_combined_indicators(self):
        self.add_event(
            "Invoke-WebRequest -OutFile test.txt\n"
            "Invoke-Expression"
        )

        result = self.run_detection()

        self.assertEqual(result["created"], 2)

        self.assertEqual(
            self.alert_rules(),
            {
                "powershell_download_v1",
                "powershell_download_execute_v1",
            },
        )

    def test_repeated_detection(self):
        self.add_event(
            "Invoke-WebRequest -OutFile test.txt"
        )

        first = self.run_detection()
        original_id = self.alerts()[0].id

        second = self.run_detection()

        self.assertEqual(first["created"], 1)
        self.assertEqual(second["created"], 0)
        self.assertEqual(second["existing"], 1)
        self.assertEqual(len(self.alerts()), 1)
        self.assertEqual(
            self.alerts()[0].id, original_id
        )

    def test_incomplete_script(self):
        self.add_event(
            "Invoke-WebRequest",
            number=1,
            total=2,
        )

        result = self.run_detection()

        self.assertEqual(result["created"], 0)
        self.assertEqual(
            result["statuses"].get("incomplete"), 1
        )

    def test_late_fragment(self):
        first = self.add_event(
            "Invoke-WebRequest ",
            number=1,
            total=2,
        )

        self.assertEqual(
            self.run_detection()["created"], 0
        )

        second = self.add_event(
            "-OutFile test.txt",
            number=2,
            total=2,
            offset=1,
            received_offset=120,
        )

        result = self.run_detection(
            since=self.now + timedelta(seconds=100)
        )

        self.assertEqual(result["created"], 1)

        self.assertEqual(
            self.alerts()[0].evidence_ids,
            [str(first.id), str(second.id)],
        )

    def test_different_agents(self):
        self.add_event(
            "Invoke-WebRequest ",
            number=1,
            total=2,
            agent=0,
        )

        self.add_event(
            "-OutFile test.txt",
            number=2,
            total=2,
            agent=1,
        )

        self.assertEqual(
            self.run_detection()["created"], 0
        )

    def test_different_servers(self):
        self.add_event(
            "Invoke-WebRequest ",
            number=1,
            total=2,
            agent=0,
        )

        self.add_event(
            "-OutFile test.txt",
            number=2,
            total=2,
            agent=2,
        )

        self.assertEqual(
            self.run_detection()["created"], 0
        )

    def test_conflicting_fragments(self):
        self.add_event(
            "Invoke-WebRequest ",
            number=1,
            total=2,
        )

        self.add_event(
            "Different content",
            number=1,
            total=2,
        )

        self.add_event(
            "-OutFile test.txt",
            number=2,
            total=2,
        )

        result = self.run_detection()

        self.assertEqual(result["created"], 0)
        self.assertEqual(
            result["statuses"].get("conflict"), 1
        )

    def test_duplicate_fragment(self):
        self.add_event(
            "Invoke-WebRequest ",
            number=1,
            total=2,
        )

        self.add_event(
            "Invoke-WebRequest ",
            number=1,
            total=2,
        )

        self.add_event(
            "-OutFile test.txt",
            number=2,
            total=2,
        )

        result = self.run_detection()

        self.assertEqual(result["created"], 1)
        self.assertEqual(
            self.alerts()[0].event_count, 2
        )

    def test_synthetic_excluded(self):
        self.add_event(
            "Invoke-WebRequest -OutFile test.txt",
            synthetic=True,
        )

        self.assertEqual(
            self.run_detection()["created"], 0
        )

    def test_wrong_provider(self):
        self.add_event(
            "Invoke-WebRequest -OutFile test.txt",
            provider="Unknown",
        )

        self.assertEqual(
            self.run_detection()["created"], 0
        )

    def test_wrong_channel(self):
        self.add_event(
            "Invoke-WebRequest -OutFile test.txt",
            channel="Security",
        )

        self.assertEqual(
            self.run_detection()["created"], 0
        )

    def test_evidence(self):
        first = self.add_event(
            "Invoke-WebRequest ",
            number=1,
            total=2,
            offset=0,
        )

        second = self.add_event(
            "-OutFile test.txt",
            number=2,
            total=2,
            offset=5,
        )

        self.run_detection()

        alert = self.alerts()[0]

        self.assertEqual(alert.event_count, 2)
        self.assertFalse(alert.synthetic)

        self.assertEqual(
            alert.evidence_ids,
            [str(first.id), str(second.id)],
        )

        self.assertEqual(
            alert.window_start, first.occurred_at
        )

        self.assertEqual(
            alert.window_end, second.occurred_at
        )

    def test_dry_run(self):
        self.add_event(
            "Invoke-WebRequest -OutFile test.txt"
        )

        result = self.run_detection(apply=False)

        self.assertEqual(result["found"], 1)
        self.assertEqual(result["created"], 0)
        self.assertEqual(self.alerts(), [])

    def test_since_excludes_old_script(self):
        self.add_event(
            "Invoke-WebRequest -OutFile test.txt",
            offset=-300,
        )

        result = self.run_detection(
            since=self.now
        )

        self.assertEqual(result["found"], 0)
        self.assertEqual(result["created"], 0)



    def add_process_event(self):
        event = Event(
            agent_id=self.agents[0].id,
            source="windows.security",
            severity="info",
            message="Controlled process creation test",
            occurred_at=self.now,
            received_at=self.now,
            payload={
                "event_id": 4688,
                "record_id": 12345,
                "provider":
                    "Microsoft-Windows-Security-Auditing",
                "log_name": "Security",
                "synthetic": False,
                "event_data": {
                    "NewProcessName": "powershell.exe",
                    "CommandLine":
                        "powershell.exe -EncodedCommand TEST",
                },
            },
        )

        self.db.add(event)
        self.db.flush()

        return event

    def test_process_encoded_alert(self):
        event = self.add_process_event()

        result = self.run_detection()

        self.assertEqual(result["created"], 1)

        alert = self.alerts()[0]

        self.assertEqual(
            alert.rule_id,
            "powershell_encoded_command_v1",
        )

        self.assertEqual(
            alert.evidence_ids,
            [str(event.id)],
        )

    def test_process_repeated_detection(self):
        self.add_process_event()

        self.assertEqual(
            self.run_detection()["created"], 1
        )

        self.assertEqual(
            self.run_detection()["created"], 0
        )

        self.assertEqual(len(self.alerts()), 1)

    def test_process_duplicate_event(self):
        self.add_process_event()
        self.add_process_event()

        self.assertEqual(
            self.run_detection()["created"], 1
        )

    def test_process_dry_run(self):
        self.add_process_event()

        result = self.run_detection(apply=False)

        self.assertEqual(result["found"], 1)
        self.assertEqual(result["created"], 0)
        self.assertEqual(self.alerts(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
