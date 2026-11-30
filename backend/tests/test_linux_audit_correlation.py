import unittest
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select, text
from app.database import SessionLocal
from app.models import Agent, Server, Event, Alert
from app.linux_audit_correlate import detect
from app.linux_audit_detection import AUDIT_SIGNATURES


RULE_ID = "linux_identity_change_v1"


class LinuxAuditCorrelationTests(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.addCleanup(self.db.close)
        self.addCleanup(self.db.rollback)

        if self.db.scalar(text("SELECT current_database()")) != "siem_windows_test":
            raise RuntimeError("Tests require siem_windows_test")

        self.servers = [
            Server(hostname="linux-audit-" + uuid4().hex)
            for _ in range(2)
        ]
        self.db.add_all(self.servers)
        self.db.flush()

        self.agents = [
            Agent(server_id=self.servers[i].id, name=f"test-agent-{n}")
            for n, i in enumerate([0, 0, 1])
        ]
        self.db.add_all(self.agents)
        self.db.flush()

        self.now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.record = 0

    def add_event(self, offset=0, agent=0,
                  received_offset=None, source="linux.auditd",
                  **changes):
        self.record += 1

        payload = {
            "audit_id": f"{self.now.timestamp() + offset}:{self.record}",
            "audit_key": "siem_identity_change",
            "audit_category": "identity_management",
            "event_type": "file_change",
            "service": "auditd",
            "synthetic": False,
            "outcome": "success",
            "path": "/etc/passwd",
            "paths": ["/etc/passwd"],
            "program": "useradd",
            "executable": "/usr/sbin/useradd",
            "username": "test-admin",
            "pid": "1234",
            "syscall": "rename",
        }
        payload.update(changes)

        event = Event(
            agent_id=self.agents[agent].id,
            source=source,
            severity="info",
            message="Controlled Auditd test",
            occurred_at=self.now + timedelta(seconds=offset),
            received_at=self.now + timedelta(
                seconds=offset if received_offset is None else received_offset
            ),
            payload=payload,
        )
        self.db.add(event)
        self.db.flush()
        return event

    def detect_for(self, apply=True, since=None, server=0):
        return detect(
            self.db,
            apply=apply,
            since=since,
            server_id=self.servers[server].id,
        )

    def alerts(self, server=0):
        return self.db.scalars(
            select(Alert).where(
                Alert.server_id == self.servers[server].id,
                Alert.rule_id.like("linux_%"),
            )
        ).all()

    def test_single_event(self):
        event = self.add_event()
        counters, created, updated = self.detect_for()
        self.assertEqual((created, updated), (1, 0))
        self.assertEqual(counters[RULE_ID], 1)
        self.assertEqual(self.alerts()[0].evidence_ids, [str(event.id)])

    def test_group_same_process(self):
        events = [self.add_event(offset=i) for i in range(4)]
        self.assertEqual(self.detect_for()[1], 1)
        self.assertEqual(self.alerts()[0].event_count, 4)
        self.assertEqual(
            self.alerts()[0].evidence_ids,
            [str(event.id) for event in events],
        )

    def test_different_pid(self):
        self.add_event(pid="100")
        self.add_event(pid="200")
        self.assertEqual(self.detect_for()[1], 2)

    def test_time_boundary(self):
        self.add_event(offset=9)
        self.add_event(offset=10)
        self.assertEqual(self.detect_for()[1], 2)

    def test_different_agents(self):
        self.add_event(agent=0)
        self.add_event(agent=1)
        self.assertEqual(self.detect_for()[1], 2)

    def test_different_servers(self):
        self.add_event(agent=0)
        self.add_event(agent=2)
        self.assertEqual(self.detect_for(server=0)[1], 1)
        self.assertEqual(len(self.alerts(1)), 0)
        self.assertEqual(self.detect_for(server=1)[1], 1)

    def test_different_users(self):
        self.add_event(username="admin-one")
        self.add_event(username="admin-two")
        self.assertEqual(self.detect_for()[1], 2)

    def test_duplicate_event(self):
        first = self.add_event(audit_id="1767225600.0:500")
        self.add_event(
            audit_id="1767225600.0:500",
            received_offset=5,
        )
        self.assertEqual(self.detect_for()[1], 1)
        self.assertEqual(self.alerts()[0].event_count, 1)
        self.assertEqual(self.alerts()[0].evidence_ids, [str(first.id)])

    def test_repeated_detection(self):
        self.add_event()
        self.detect_for()
        original = self.alerts()[0].id
        self.assertEqual(self.detect_for()[1:], (0, 0))
        self.assertEqual(len(self.alerts()), 1)
        self.assertEqual(self.alerts()[0].id, original)

    def test_late_event(self):
        first = self.add_event(offset=1)
        self.detect_for()
        original = self.alerts()[0].id

        late = self.add_event(offset=2, received_offset=30)

        result = self.detect_for(
            since=self.now + timedelta(seconds=20)
        )
        self.assertEqual(result[1:], (0, 1))
        alert = self.alerts()[0]
        self.assertEqual(alert.id, original)
        self.assertEqual(alert.event_count, 2)
        self.assertEqual(
            alert.evidence_ids, [str(first.id), str(late.id)]
        )

    def test_dry_run(self):
        self.add_event()
        counters, created, updated = self.detect_for(apply=False)
        self.assertEqual(counters[RULE_ID], 1)
        self.assertEqual((created, updated), (0, 0))
        self.assertEqual(self.alerts(), [])

    def test_invalid_events(self):
        self.add_event(synthetic=True)
        self.add_event(outcome="failure")
        self.add_event(source="linux.journald")
        self.assertEqual(self.detect_for()[1], 0)

    def test_since_filter(self):
        self.add_event()
        result = self.detect_for(
            since=self.now + timedelta(seconds=60)
        )
        self.assertEqual(sum(result[0].values()), 0)

    def test_invalid_pid(self):
        self.add_event(pid="²")
        self.assertEqual(self.detect_for()[1], 1)

    def test_all_five_rules(self):
        for key, (rule_id, category, files, directories) in AUDIT_SIGNATURES.items():
            path = files[0] if files else directories[0] + "/test"
            self.add_event(
                audit_key=key,
                audit_category=category,
                path=path,
                paths=[path],
            )

        counters, created, updated = self.detect_for()
        self.assertEqual((created, updated), (5, 0))
        self.assertEqual(len(counters), 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
