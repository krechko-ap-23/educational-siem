#!/usr/bin/env python3

import argparse
import getpass
import json
import os
import re
import ssl
import sys
import warnings

from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)
from uuid import UUID


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(
        self, req, fp, code, msg, headers, newurl
    ):
        return None


def main():
    parser = argparse.ArgumentParser(
        description="Register a SIEM LAB collector"
    )

    parser.add_argument("--url", required=True)
    parser.add_argument("--ca", required=True)

    source = parser.add_mutually_exclusive_group(
        required=True
    )

    source.add_argument("--hostname")
    source.add_argument("--server-id", type=UUID)

    parser.add_argument("--name", required=True)
    parser.add_argument("--version")
    parser.add_argument("--output", required=True)
    parser.add_argument("--admin-token-stdin", action="store_true")

    args = parser.parse_args()

    parsed = urlsplit(args.url)

    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        parser.error("Expected an HTTPS base URL")

    base = args.url.rstrip("/")

    requested = Path(args.output).expanduser()
    parent = requested.parent.resolve(strict=True)
    output = parent / requested.name

    root = Path(__file__).resolve().parents[1]

    if output == root or root in output.parents:
        parser.error("Token file must be outside repository")

    stat = parent.stat()

    if (
        stat.st_uid != os.getuid()
        or stat.st_mode & 0o077
    ):
        parser.error(
            "Output directory must be private (mode 700)"
        )

    if output.exists() or output.is_symlink():
        parser.error("Output file already exists")

    context = ssl.create_default_context(
        cafile=str(Path(args.ca).expanduser())
    )

    client = build_opener(
        ProxyHandler({}),
        HTTPSHandler(context=context),
        NoRedirect(),
    )

    if args.admin_token_stdin:
        admin_token = sys.stdin.readline().rstrip("\r\n")
    else:
        with warnings.catch_warnings():
            warnings.simplefilter(
                "error", getpass.GetPassWarning
            )

            admin_token = getpass.getpass(
                "SIEM admin token: "
            )

    if len(admin_token) < 32:
        raise RuntimeError("Invalid admin token")

    def request(method, path, data=None):
        body = (
            None if data is None
            else json.dumps(data).encode("utf-8")
        )

        req = Request(
            base + path,
            data=body,
            headers={
                "Authorization": "Bearer " + admin_token,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method=method,
        )

        try:
            with client.open(req, timeout=15) as response:
                result = json.load(response)

        except HTTPError as exc:
            raise RuntimeError(
                f"{method} {path}: HTTP {exc.code}"
            ) from None

        except (URLError, TimeoutError, OSError, ValueError):
            raise RuntimeError(
                f"{method} {path}: request failed"
            ) from None

        if not isinstance(result, dict):
            raise RuntimeError("Invalid API response")

        return result

    fd = os.open(
        output,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )

    finished = False

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            if args.server_id:
                server = request(
                    "GET",
                    f"/servers/{args.server_id}",
                )
            else:
                server = request(
                    "POST",
                    "/servers",
                    {
                        "hostname": args.hostname,
                        "description": "SIEM LAB monitored source",
                    },
                )

            server_id = UUID(server["id"])

            if args.server_id and server_id != args.server_id:
                raise RuntimeError("Server ID mismatch")

            print("Server ID:", server_id, flush=True)

            agent_data = {
                "server_id": str(server_id),
                "name": args.name,
            }

            if args.version:
                agent_data["version"] = args.version

            agent = request(
                "POST",
                "/agents",
                agent_data,
            )

            agent_id = UUID(agent["id"])

            print("Agent ID:", agent_id, flush=True)

            if (
                UUID(agent["server_id"]) != server_id
                or agent["is_active"] is not True
            ):
                raise RuntimeError("Invalid agent response")

            credentials = request(
                "POST",
                f"/agents/{agent_id}/token",
            )

            if UUID(credentials["agent_id"]) != agent_id:
                raise RuntimeError("Agent ID mismatch")

            token = credentials["token"]

            if not isinstance(token, str) or not re.fullmatch(
                r"siem_agent_[A-Za-z0-9_-]{43}",
                token,
            ):
                raise RuntimeError("Invalid agent token")

            json.dump(
                {
                    "agent_id": str(agent_id),
                    "token": token,
                },
                file,
                indent=2,
            )

            file.write("\n")
            file.flush()
            os.fsync(file.fileno())

        finished = True

    finally:
        if not finished:
            output.unlink(missing_ok=True)

    print("Token file:", output)
    print("SIEM AGENT REGISTRATION: SUCCESS")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
