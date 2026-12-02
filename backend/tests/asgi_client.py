"""Minimal ASGI client for integration tests without HTTPX."""

import asyncio
import json as json_module

from urllib.parse import urlencode, urljoin, urlsplit


class Response:
    def __init__(self, status_code, headers, body):
        self.status_code = status_code
        self.headers = headers
        self.body = body
        self.text = body.decode("utf-8", errors="replace")

    def json(self):
        return json_module.loads(self.body)


class ASGIClient:
    def __init__(
        self,
        app,
        base_url="http://testserver",
        follow_redirects=False,
    ):
        if follow_redirects:
            raise ValueError("Redirect following is not supported")

        self.app = app
        self.base_url = base_url.rstrip("/") + "/"
        self.cookies = {}

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def post(self, path, **kwargs):
        return self.request("POST", path, **kwargs)

    def request(
        self,
        method,
        path,
        headers=None,
        json=None,
        data=None,
    ):
        url = urlsplit(urljoin(self.base_url, path))

        request_headers = {
            "host": url.netloc,
        }

        if json is not None and data is not None:
            raise ValueError("Choose JSON or form data")

        if json is not None:
            body = json_module.dumps(json).encode("utf-8")
            request_headers["content-type"] = "application/json"

        elif data is not None:
            body = urlencode(data).encode("utf-8")
            request_headers["content-type"] = (
                "application/x-www-form-urlencoded"
            )

        else:
            body = b""

        request_headers["content-length"] = str(len(body))

        if self.cookies:
            request_headers["cookie"] = "; ".join(
                f"{key}={value}"
                for key, value in self.cookies.items()
            )

        request_headers.update({
            key.lower(): value
            for key, value in (headers or {}).items()
        })

        scope = {
            "type": "http",
            "asgi": {
                "version": "3.0",
                "spec_version": "2.4",
            },
            "http_version": "1.1",
            "method": method,
            "scheme": url.scheme,
            "path": url.path,
            "raw_path": url.path.encode(),
            "query_string": url.query.encode(),
            "root_path": "",
            "headers": [
                (key.encode(), value.encode())
                for key, value in request_headers.items()
            ],
            "client": ("127.0.0.1", 12345),
            "server": (
                url.hostname,
                url.port or (
                    443 if url.scheme == "https" else 80
                ),
            ),
            "state": {},
        }

        async def execute():
            sent = False
            completed = asyncio.Event()
            status = None
            response_headers = {}
            chunks = []

            async def receive():
                nonlocal sent

                if not sent:
                    sent = True
                    return {
                        "type": "http.request",
                        "body": body,
                        "more_body": False,
                    }

                await completed.wait()

                return {"type": "http.disconnect"}

            async def send(message):
                nonlocal status

                if message["type"] == "http.response.start":
                    status = message["status"]

                    response_headers.update({
                        key.decode().lower(): value.decode()
                        for key, value in message["headers"]
                    })

                elif message["type"] == "http.response.body":
                    chunks.append(message.get("body", b""))

                    if not message.get("more_body", False):
                        completed.set()

            await asyncio.wait_for(
                self.app(scope, receive, send),
                timeout=15,
            )

            if status is None:
                raise RuntimeError("No ASGI response")

            return Response(
                status,
                response_headers,
                b"".join(chunks),
            )

        return asyncio.run(execute())
