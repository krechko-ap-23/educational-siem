SUDO_ROOT_COMMAND = "linux_sudo_root_command_v1"
SUDO_ACCESS_DENIED = "linux_sudo_access_denied_v1"
SUDO_FAILED_AUTH = "linux_sudo_failed_auth_v1"
SUDO_FAILED_THEN_ROOT = "linux_sudo_failed_then_root_v1"

FAILURE_THRESHOLD = 3
FAILURE_WINDOW_SECONDS = 120
SUCCESS_WINDOW_SECONDS = 300


def valid_text(value):
    return isinstance(value, str) and bool(value.strip())


def classify_sudo_event(source, payload):
    if source != "linux.journald":
        return None

    if not isinstance(payload, dict):
        return None

    if payload.get("service") != "sudo":
        return None

    if payload.get("identifier") != "sudo":
        return None

    if payload.get("journal_stream") != "sudo":
        return None

    if payload.get("synthetic") is not False:
        return None

    if not valid_text(payload.get("journal_cursor")):
        return None

    if not valid_text(payload.get("username")):
        return None

    event_type = payload.get("event_type")
    outcome = payload.get("outcome")

    if (
        event_type == "sudo_command"
        and outcome == "accepted"
        and payload.get("target_user") == "root"
    ):
        return "root_command"

    if (
        event_type == "sudo_access_denied"
        and outcome == "denied"
    ):
        return "access_denied"

    if (
        event_type == "sudo_authentication_failure"
        and outcome == "failure"
    ):
        return "authentication_failure"

    if (
        event_type == "sudo_session_opened"
        and outcome == "success"
        and payload.get("target_user") == "root"
        and str(payload.get("target_uid")) == "0"
    ):
        return "root_session"

    return None


def matching_rules(source, payload):
    classification = classify_sudo_event(source, payload)

    if classification == "root_command":
        return [SUDO_ROOT_COMMAND]

    if classification == "access_denied":
        return [SUDO_ACCESS_DENIED]

    return []
