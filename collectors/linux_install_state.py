import json
import re
import subprocess
import time

from pathlib import Path


def write_state(path, value):
    path = Path(path)

    with path.open("x", encoding="utf-8") as output:
        json.dump(value, output, ensure_ascii=False)
        output.write("\n")

    path.chmod(0o600)


def initialize_system(state, cursor, audit_log):
    if not isinstance(cursor, str) or not cursor.strip():
        raise ValueError("Invalid initial journal cursor")

    stat = Path(audit_log).stat()

    for name in (
        "journald.cursor",
        "journald-ssh.cursor",
        "journald-sudo.cursor",
    ):
        path = state / name

        with path.open("x", encoding="utf-8") as output:
            output.write(cursor.strip() + "\n")

        path.chmod(0o600)

    write_state(
        state / "auditd.cursor.json",
        {
            "inode": stat.st_ino,
            "offset": stat.st_size,
        },
    )


def nginx_container_id(compose_dir, service):
    result = subprocess.run(
        [
            "docker", "compose", "ps",
            "-q", service,
        ],
        cwd=compose_dir,
        check=True,
        capture_output=True,
        text=True,
    )

    ids = result.stdout.split()

    if (
        len(ids) != 1
        or not re.fullmatch(r"[a-f0-9]{12,64}", ids[0])
    ):
        raise RuntimeError(
            "Expected exactly one running Nginx container"
        )

    return ids[0]


def initialize_docker(state, compose_dir, service):
    from linux02.docker_events_queue import DockerEventQueue

    cid = nginx_container_id(
        compose_dir,
        service,
    )

    timestamp = time.time_ns()

    write_state(
        state / "linux02-nginx-cursor.json",
        {
            "container_id": cid,
            "last_ns": timestamp,
            "hashes": [],
        },
    )

    queue = DockerEventQueue(
        state / "queue.sqlite3"
    )

    queue.initialize_cursor(timestamp)


def required_state_files(profile):
    if profile == "system":
        return (
            "journald.cursor",
            "journald-ssh.cursor",
            "journald-sudo.cursor",
            "auditd.cursor.json",
        )

    if profile == "docker":
        return (
            "linux02-nginx-cursor.json",
            "queue.sqlite3",
        )

    raise ValueError("Unsupported profile")
