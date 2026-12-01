#!/usr/bin/env python3

import argparse
import json
import os
import re
import shutil
import ssl
import subprocess
import sys

from pathlib import Path

if __package__:
    from .collector_config import (
        read_agent_credentials,
        validate_ingest_url,
    )
else:
    from collector_config import (
        read_agent_credentials,
        validate_ingest_url,
    )


if __package__:
    from .linux_install_prepare import prepare_installation
else:
    from linux_install_prepare import prepare_installation


if __package__:
    from .linux_install_units import register_units
else:
    from linux_install_units import register_units


SOURCE = Path(__file__).resolve().parent

COMMON_FILES = [
    "collector_config.py",
]

PROFILE_FILES = {
    "system": [
        "journald_once.py",
        "linux01/journald_security_once.py",
        "linux01/sudo_normalizer.py",
        "linux01/auditd_once.py",
    ],
    "docker": [
        "linux02/collect_once.py",
        "linux02/docker_log_parser.py",
        "linux02/normalize.py",
        "linux02/docker_events_agent.py",
        "linux02/docker_events_capture.py",
        "linux02/docker_events_delivery.py",
        "linux02/docker_events_normalizer.py",
        "linux02/docker_events_queue.py",
    ],
}


def installation_paths(instance):
    if not re.fullmatch(
        r"[a-z0-9][a-z0-9-]{0,40}", instance
    ):
        raise ValueError("Invalid instance name")

    return {
        "code": Path("/opt/siem-lab/agents") / instance,
        "config": Path("/etc/siem-lab/agents") / instance,
        "state": Path("/var/lib/siem-lab/agents") / instance,
    }


def require_tool(name):
    if shutil.which(name) is None:
        raise RuntimeError(f"Required tool missing: {name}")


def latest_journal_cursor():
    result = subprocess.run(
        [
            "journalctl",
            "-q",
            "-n", "1",
            "--output=json",
            "--no-pager",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )

    lines = result.stdout.splitlines()

    if not lines:
        raise RuntimeError("No accessible journal records")

    record = json.loads(lines[-1])
    cursor = record.get("__CURSOR")

    if not isinstance(cursor, str) or not cursor:
        raise RuntimeError("Invalid journal cursor")

    return cursor


def check_nginx(compose_dir, service):
    if not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.-]*", service
    ):
        raise ValueError("Invalid Compose service name")

    result = subprocess.run(
        ["docker", "compose", "ps", "-q", service],
        cwd=compose_dir,
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )

    if not re.fullmatch(
        r"[a-f0-9]{12,64}", result.stdout.strip()
    ):
        raise RuntimeError(
            "Expected exactly one running Nginx container"
        )


def preflight(args):
    paths = installation_paths(args.instance)

    validate_ingest_url(args.url)

    if os.geteuid() != 0:
        raise RuntimeError(
            "Run installation preflight with sudo"
        )

    require_tool("systemctl")

    token_file = args.token_file.resolve(strict=True)
    ca_file = args.ca.resolve(strict=True)

    if token_file.stat().st_mode & 0o077:
        raise RuntimeError(
            "Agent token file must have private permissions"
        )

    read_agent_credentials(
        token_file,
        config_file=token_file,
    )

    ssl.create_default_context(cafile=str(ca_file))

    print("Agent credentials and CA: OK")

    for name in COMMON_FILES + PROFILE_FILES[args.profile]:
        if not (SOURCE / name).is_file():
            raise RuntimeError(f"Collector source missing: {name}")

    print("Collector source files: OK")

    existing = [
        path.exists() or path.is_symlink()
        for path in paths.values()
    ]

    if any(existing) and not all(existing):
        raise RuntimeError(
            "Partial installation exists; inspection required"
        )

    if args.profile == "system":
        if args.compose_dir is not None:
            raise ValueError(
                "Compose directory applies only to docker profile"
            )

        require_tool("journalctl")

        latest_journal_cursor()

        print("Journald access: OK")

        audit_log = args.audit_log.resolve(strict=True)

        if audit_log.name != "audit.log":
            raise ValueError("Expected audit.log filename")

        with audit_log.open("rb"):
            pass

        print("Auditd log access: OK")

    else:
        require_tool("docker")

        if args.compose_dir is None:
            raise ValueError(
                "Docker profile requires --compose-dir"
            )

        compose_dir = args.compose_dir.resolve(strict=True)

        check_nginx(compose_dir, args.compose_service)

        print("Docker and Nginx access: OK")

    print("Instance:", args.instance)
    print("Profile:", args.profile)

    for name, path in paths.items():
        print(f"{name}: {path}")

    return paths


def main():
    parser = argparse.ArgumentParser(
        description="SIEM LAB Linux collector installer"
    )

    parser.add_argument("--instance", required=True)

    parser.add_argument(
        "--profile",
        required=True,
        choices=["system", "docker"],
    )

    parser.add_argument("--url", required=True)

    parser.add_argument(
        "--token-file", required=True, type=Path
    )

    parser.add_argument(
        "--ca", required=True, type=Path
    )

    parser.add_argument(
        "--audit-log",
        type=Path,
        default=Path("/var/log/audit/audit.log"),
    )

    parser.add_argument("--compose-dir", type=Path)

    parser.add_argument(
        "--compose-service", default="nginx"
    )

    mode = parser.add_mutually_exclusive_group(
        required=True
    )

    mode.add_argument(
        "--check",
        action="store_true",
    )

    mode.add_argument(
        "--prepare-only",
        action="store_true",
    )

    mode.add_argument(
        "--install",
        action="store_true",
    )

    args = parser.parse_args()

    paths = preflight(args)

    if args.check:
        print("SIEM LINUX INSTALLATION PREFLIGHT: SUCCESS")
        return

    if args.install:
        require_tool("systemd-analyze")

    os.umask(0o077)

    prepare_installation(
        args,
        paths,
        SOURCE,
        COMMON_FILES + PROFILE_FILES[args.profile],
        latest_journal_cursor,
    )

    if args.prepare_only:
        print("No systemd units registered")
        print("SIEM LINUX INSTALLATION PREPARATION: SUCCESS")
        return

    register_units(
        args.instance,
        args.profile,
        paths,
    )

    print("SIEM LINUX INSTALLATION: SUCCESS")


if __name__ == "__main__":
    try:
        main()
    except (
        ValueError, OSError, RuntimeError,
        subprocess.SubprocessError,
    ) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
