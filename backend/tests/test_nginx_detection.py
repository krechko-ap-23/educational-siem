import unittest

from app.nginx_detection import classify_nginx_event


class NginxDetectionTests(unittest.TestCase):

    def classify(self, source="nginx.access", **changes):
        payload = {
            "service": "nginx",
            "event_type": "http_request",
            "synthetic": False,
            "src_ip": "192.168.56.105",
            "status_code": 200,
            "http_method": "GET",
            "url_path": "/",
            "container_name": "siem-nginx-nginx-1",
        }

        payload.update(changes)

        return classify_nginx_event(source, payload)

    def test_normal_request(self):
        result = self.classify()

        self.assertFalse(result["access_denied"])
        self.assertFalse(result["server_error"])
        self.assertFalse(result["scan_candidate"])
        self.assertEqual(result["indicators"], [])

    def test_access_denied(self):
        for status in (401, 403):
            with self.subTest(status=status):
                self.assertTrue(
                    self.classify(
                        status_code=status
                    )["access_denied"]
                )

    def test_server_errors(self):
        for status in (500, 502, 503, 504, 599):
            with self.subTest(status=status):
                self.assertTrue(
                    self.classify(
                        status_code=status
                    )["server_error"]
                )

    def test_scan_candidates(self):
        for status in (403, 404):
            with self.subTest(status=status):
                self.assertTrue(
                    self.classify(
                        status_code=status
                    )["scan_candidate"]
                )

    def test_environment_file(self):
        for path in ("/.env", "/config/.env.local"):
            with self.subTest(path=path):
                self.assertIn(
                    "environment_file",
                    self.classify(url_path=path)["indicators"],
                )

    def test_git_repository(self):
        self.assertIn(
            "git_repository",
            self.classify(
                url_path="/.git/config"
            )["indicators"],
        )

    def test_path_traversal(self):
        self.assertIn(
            "path_traversal",
            self.classify(
                url_path="/files/../example"
            )["indicators"],
        )

    def test_encoded_path(self):
        self.assertIn(
            "path_traversal",
            self.classify(
                url_path="/files/%2e%2e/example"
            )["indicators"],
        )

    def test_query_ignored(self):
        result = self.classify(
            url_path="/search?q=example"
        )

        self.assertEqual(result["path"], "/search")
        self.assertEqual(result["indicators"], [])

    def test_benign_filename(self):
        self.assertEqual(
            self.classify(
                url_path="/documentation/file.env.txt"
            )["indicators"],
            [],
        )

    def test_ipv6(self):
        self.assertEqual(
            self.classify(
                src_ip="2001:0db8::1"
            )["src_ip"],
            "2001:db8::1",
        )

    def test_invalid_ip(self):
        self.assertIsNone(
            self.classify(src_ip="invalid-address")
        )

    def test_synthetic_excluded(self):
        self.assertIsNone(
            self.classify(synthetic=True)
        )

    def test_missing_synthetic(self):
        self.assertIsNone(
            self.classify(synthetic=None)
        )

    def test_wrong_source(self):
        self.assertIsNone(
            self.classify(source="docker.container")
        )

    def test_wrong_service(self):
        self.assertIsNone(
            self.classify(service="ssh")
        )

    def test_wrong_event_type(self):
        self.assertIsNone(
            self.classify(event_type="container_log")
        )

    def test_invalid_status(self):
        for status in (None, "404", True, 99, 600):
            with self.subTest(status=status):
                self.assertIsNone(
                    self.classify(status_code=status)
                )

    def test_invalid_path(self):
        self.assertIsNone(
            self.classify(url_path=None)
        )

    def test_missing_container(self):
        self.assertIsNone(
            self.classify(container_name=None)
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
