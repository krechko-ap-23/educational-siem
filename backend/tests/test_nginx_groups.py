import unittest

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.nginx_groups import find_nginx_groups

from app.nginx_detection import (
    NGINX_ACCESS_DENIED,
    NGINX_SERVER_ERRORS,
    NGINX_WEB_SCAN,
    NGINX_SUSPICIOUS,
)


class NginxGroupTests(unittest.TestCase):

    def setUp(self):
        self.start = datetime(
            2026, 11, 30, tzinfo=timezone.utc
        )

        self.counter = 0

    def event(self, seconds, server="server-1", **changes):
        self.counter += 1

        payload = {
            "service": "nginx",
            "event_type": "http_request",
            "synthetic": False,
            "src_ip": "192.168.56.105",
            "status_code": 403,
            "http_method": "GET",
            "url_path": "/private",
            "container_name": "nginx-1",
            "docker_log_id": f"log-{self.counter}",
        }

        payload.update(changes)

        timestamp = self.start + timedelta(
            seconds=seconds
        )

        return SimpleNamespace(
            id=str(self.counter),
            agent_id="agent-1",
            source="nginx.access",
            payload=payload,
            occurred_at=timestamp,
            received_at=timestamp,
        ), server

    def rules(self, rows):
        return [
            key[1]
            for key, evidence in find_nginx_groups(rows)
        ]

    def test_access_denied_threshold(self):
        rows = [
            self.event(
                i * 10,
                status_code=401 if i % 2 else 403,
            )
            for i in range(5)
        ]

        self.assertEqual(
            self.rules(rows),
            [NGINX_ACCESS_DENIED],
        )

    def test_four_requests(self):
        rows = [
            self.event(i * 10)
            for i in range(4)
        ]

        self.assertEqual(self.rules(rows), [])

    def test_exact_boundary(self):
        rows = [
            self.event(i)
            for i in (0, 30, 60, 90, 120)
        ]

        self.assertEqual(
            self.rules(rows),
            [NGINX_ACCESS_DENIED],
        )

    def test_outside_window(self):
        rows = [
            self.event(i)
            for i in (0, 30, 60, 90, 121)
        ]

        self.assertEqual(self.rules(rows), [])

    def test_different_ips(self):
        rows = [
            self.event(i)
            for i in range(4)
        ]

        rows.append(
            self.event(
                5,
                src_ip="192.168.56.106",
            )
        )

        self.assertEqual(self.rules(rows), [])

    def test_different_servers(self):
        rows = [
            self.event(i)
            for i in range(4)
        ]

        rows.append(
            self.event(5, server="server-2")
        )

        self.assertEqual(self.rules(rows), [])

    def test_server_errors_multiple_clients(self):
        rows = [
            self.event(
                i,
                status_code=500,
                src_ip=f"192.168.56.{100+i}",
            )
            for i in range(5)
        ]

        self.assertEqual(
            self.rules(rows),
            [NGINX_SERVER_ERRORS],
        )

    def test_different_containers(self):
        rows = [
            self.event(i, status_code=500)
            for i in range(4)
        ]

        rows.append(
            self.event(
                5,
                status_code=502,
                container_name="nginx-2",
            )
        )

        self.assertEqual(self.rules(rows), [])

    def test_scan_distinct_paths(self):
        rows = [
            self.event(
                i,
                status_code=404,
                url_path=f"/missing-{i}",
            )
            for i in range(5)
        ]

        self.assertEqual(
            self.rules(rows),
            [NGINX_WEB_SCAN],
        )

    def test_scan_repeated_path(self):
        rows = [
            self.event(
                i,
                status_code=404,
                url_path="/missing",
            )
            for i in range(5)
        ]

        self.assertEqual(self.rules(rows), [])

    def test_query_variants(self):
        rows = [
            self.event(
                i,
                status_code=404,
                url_path=f"/missing?test={i}",
            )
            for i in range(5)
        ]

        self.assertEqual(self.rules(rows), [])

    def test_suspicious_request(self):
        rows = [
            self.event(
                0,
                status_code=404,
                url_path="/.env",
            )
        ]

        self.assertEqual(
            self.rules(rows),
            [NGINX_SUSPICIOUS],
        )

    def test_duplicate_log(self):
        rows = [
            self.event(i)
            for i in range(4)
        ]

        rows.append(
            self.event(
                5,
                docker_log_id=rows[0][0].payload[
                    "docker_log_id"
                ],
            )
        )

        self.assertEqual(self.rules(rows), [])

    def test_continuous_requests(self):
        rows = [
            self.event(i)
            for i in range(10)
        ]

        self.assertEqual(
            self.rules(rows),
            [NGINX_ACCESS_DENIED],
        )

    def test_independent_series(self):
        rows = [
            self.event(i)
            for i in range(5)
        ]

        rows.extend(
            self.event(200 + i)
            for i in range(5)
        )

        self.assertEqual(
            self.rules(rows),
            [
                NGINX_ACCESS_DENIED,
                NGINX_ACCESS_DENIED,
            ],
        )

    def test_input_order(self):
        rows = [
            self.event(i)
            for i in range(5)
        ]

        self.assertEqual(
            find_nginx_groups(rows),
            find_nginx_groups(list(reversed(rows))),
        )

    def test_evidence_count(self):
        rows = [
            self.event(i)
            for i in range(5)
        ]

        groups = find_nginx_groups(rows)

        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0][1]), 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
