import json
import sys
import unittest

from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "linux02"),
)

from normalize import normalize_nginx_log
from docker_log_parser import parse_docker_log_line


class NginxNormalizationTests(unittest.TestCase):

    def access_log(self, path):
        return (
            '192.168.56.105 - - '
            '[30/Nov/2026:16:00:00 +0000] '
            f'"GET {path} HTTP/1.1" '
            '404 153 "-" "curl"'
        )

    def test_normal_path(self):
        event = normalize_nginx_log(
            self.access_log("/index.html")
        )

        self.assertEqual(
            event["payload"]["url_path"], "/index.html"
        )

        self.assertFalse(
            event["payload"]["query_redacted"]
        )

    def test_query_redaction(self):
        marker = "SIEM_SECRET_TEST_VALUE"

        event = normalize_nginx_log(
            self.access_log(
                f"/search?token={marker}"
            )
        )

        self.assertEqual(
            event["payload"]["url_path"], "/search"
        )

        self.assertTrue(
            event["payload"]["query_redacted"]
        )

        self.assertNotIn(marker, json.dumps(event))

    def test_multiple_parameters(self):
        event = normalize_nginx_log(
            self.access_log(
                "/search?token=secret1&password=secret2"
            )
        )

        result = json.dumps(event)

        self.assertNotIn("secret1", result)
        self.assertNotIn("secret2", result)

    def test_empty_query(self):
        event = normalize_nginx_log(
            self.access_log("/search?")
        )

        self.assertTrue(
            event["payload"]["query_redacted"]
        )

    def test_encoded_question_mark(self):
        event = normalize_nginx_log(
            self.access_log("/file%3Fname")
        )

        self.assertEqual(
            event["payload"]["url_path"],
            "/file%3Fname",
        )

    def test_error_log_redaction(self):
        event = normalize_nginx_log(
            '2026/11/30 16:00:00 [error] '
            'request: "GET /test?token=SECRET_ERROR HTTP/1.1"'
        )

        self.assertEqual(event["source"], "nginx.error")
        self.assertNotIn("SECRET_ERROR", json.dumps(event))

    def test_fallback_redaction(self):
        event = normalize_nginx_log(
            "Unexpected message /test?token=SECRET_FALLBACK"
        )

        self.assertEqual(
            event["source"], "docker.container"
        )

        self.assertNotIn(
            "SECRET_FALLBACK", json.dumps(event)
        )

    def test_parser_integration(self):
        event = parse_docker_log_line(
            "2026-11-30T16:00:00.000Z "
            + self.access_log("/test?token=SECRET_PARSER")
        )

        self.assertEqual(
            event["payload"]["status_code"], 404
        )

        self.assertIn("occurred_at", event)

        self.assertNotIn(
            "SECRET_PARSER", json.dumps(event)
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
