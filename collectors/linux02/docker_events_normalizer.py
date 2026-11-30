import hashlib
import re

from datetime import datetime, timezone


SUPPORTED_ACTIONS = {
    "create",
    "start",
    "stop",
    "die",
    "destroy",
    "restart",
    "kill",
    "oom",
}


def safe_text(value, limit):
    if not isinstance(value, str):
        return None

    return value[:limit]


def parse_exit_code(value):
    if isinstance(value, str):
        if not re.fullmatch(r"\d{1,3}", value):
            return None

        value = int(value)

    if type(value) is not int:
        return None

    if not 0 <= value <= 255:
        return None

    return value


def normalize_docker_event(record):
    if not isinstance(record, dict):
        return None

    if record.get("Type") != "container":
        return None

    action = record.get("Action")

    if action not in SUPPORTED_ACTIONS:
        return None

    actor = record.get("Actor")

    if not isinstance(actor, dict):
        return None

    container_id = actor.get("ID")

    if (
        not isinstance(container_id, str)
        or not re.fullmatch(
            r"[0-9a-f]{64}",
            container_id,
        )
    ):
        return None

    timestamp_ns = record.get("timeNano")

    if type(timestamp_ns) is not int:
        return None

    if timestamp_ns <= 0:
        return None

    seconds, nanoseconds = divmod(
        timestamp_ns,
        1_000_000_000,
    )

    try:
        occurred_at = datetime.fromtimestamp(
            seconds,
            timezone.utc,
        ).replace(
            microsecond=nanoseconds // 1000
        )

    except (ValueError, OverflowError, OSError):
        return None

    attributes = actor.get("Attributes")

    if not isinstance(attributes, dict):
        attributes = {}

    name = safe_text(
        attributes.get("name"),
        256,
    )

    image = safe_text(
        attributes.get("image"),
        512,
    )

    exit_code = (
        parse_exit_code(attributes.get("exitCode"))
        if action == "die"
        else None
    )

    event_id = hashlib.sha256(
        (
            f"docker.lifecycle.v1|{container_id}|"
            f"{action}|{timestamp_ns}"
        ).encode("utf-8")
    ).hexdigest()

    severity = "info"

    if action == "oom":
        severity = "error"

    elif action == "die" and exit_code not in (
        None, 0, 137, 143
    ):
        severity = "warning"

    return {
        "occurred_at": occurred_at.isoformat(),
        "source": "docker.container",
        "severity": severity,
        "message": (
            f"Docker container {action}: "
            f"{container_id[:12]}"
        ),
        "payload": {
            "event_type": "container_lifecycle",
            "service": "docker",
            "action": action,
            "container_id": container_id,
            "container_name": name,
            "image": image,
            "exit_code": exit_code,
            "docker_time_ns": timestamp_ns,
            "docker_event_id": event_id,
            "docker_log_id": event_id,
            "synthetic": False,
        },
    }
