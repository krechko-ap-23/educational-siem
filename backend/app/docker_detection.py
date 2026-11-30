import re


CREATED_RULE = "docker_container_created_v1"
DESTROYED_RULE = "docker_container_destroyed_v1"
ABNORMAL_EXIT_RULE = "docker_container_abnormal_exit_v1"
RESTART_BURST_RULE = "docker_container_restart_burst_v1"

MAX_TIMESTAMP = 2**63 - 1

EXPECTED_EXIT_CODES = {0, 137, 143}

HEX_ID = re.compile(r"[0-9a-f]{64}")


def valid_id(value):
    return (
        isinstance(value, str)
        and HEX_ID.fullmatch(value) is not None
    )


def valid_docker_event(source, payload):
    if source != "docker.container":
        return False

    if not isinstance(payload, dict):
        return False

    if payload.get("event_type") != "container_lifecycle":
        return False

    if payload.get("service") != "docker":
        return False

    if payload.get("synthetic") is not False:
        return False

    if not valid_id(payload.get("container_id")):
        return False

    event_id = payload.get("docker_event_id")

    if not valid_id(event_id):
        return False

    if payload.get("docker_log_id") != event_id:
        return False

    timestamp_ns = payload.get("docker_time_ns")

    if (
        type(timestamp_ns) is not int
        or not 0 < timestamp_ns <= MAX_TIMESTAMP
    ):
        return False

    if not isinstance(payload.get("action"), str):
        return False

    return True


def classify_docker_event(source, payload):
    if not valid_docker_event(source, payload):
        return None

    action = payload["action"]

    if action == "create":
        return CREATED_RULE

    if action == "destroy":
        return DESTROYED_RULE

    if action == "oom":
        return ABNORMAL_EXIT_RULE

    if action == "die":
        exit_code = payload.get("exit_code")

        if (
            type(exit_code) is not int
            or not 0 <= exit_code <= 255
        ):
            return None

        if exit_code not in EXPECTED_EXIT_CODES:
            return ABNORMAL_EXIT_RULE

    if action == "restart":
        # Candidate for threshold correlation.
        # One restart alone must not create an alert.
        return RESTART_BURST_RULE

    return None
