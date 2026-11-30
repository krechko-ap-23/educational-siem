import re


def pam_field(message, name):
    match = re.search(
        rf"(?:^|\s){re.escape(name)}=([^\s;]+)",
        message,
    )
    return match.group(1) if match else None


def sanitize_sudo_message(message):
    return re.sub(
        r"\bCOMMAND=.*",
        "COMMAND=[REDACTED]",
        message,
        flags=re.DOTALL,
    )


def normalize_sudo(message):
    fields = {
        "service": "sudo",
        "event_type": "sudo_log",
        "synthetic": False,
    }

    # Individual PAM authentication failure.
    if message.startswith(
        "pam_unix(sudo:auth): authentication failure"
    ):
        fields.update({
            "event_type": "sudo_authentication_failure",
            "outcome": "failure",
            "username": (
                pam_field(message, "ruser")
                or pam_field(message, "logname")
            ),
            "auth_user": pam_field(message, "user"),
            "tty": pam_field(message, "tty"),
        })
        return fields

    # Summary of unsuccessful password attempts.
    match = re.match(
        r"^(\S+)\s*:\s*"
        r"([0-9]{1,4}) incorrect password attempts?\b",
        message,
        re.IGNORECASE,
    )

    if match:
        username, attempts = match.groups()
        fields.update({
            "event_type": "sudo_authentication_summary",
            "username": username,
            "reported_attempts": int(attempts),
            "outcome": "failure",
        })
        return fields

    # Policy denial.
    match = re.match(
        r"^(\S+)\s*:\s*"
        r"(?:user NOT in sudoers|command not allowed)\b",
        message,
        re.IGNORECASE,
    )

    if match:
        fields.update({
            "event_type": "sudo_access_denied",
            "username": match.group(1),
            "outcome": "denied",
        })
        return fields

    # Accepted sudo command.
    match = re.match(
        r"^(\S+)\s*:\s*TTY=(.*?)\s*;\s*"
        r"PWD=.*?;\s*USER=(\S+)\s*;\s*"
        r"COMMAND=(.+)$",
        message,
        re.DOTALL,
    )

    if match:
        username, tty, target_user, command = match.groups()

        executable = re.match(
            r"(/[A-Za-z0-9_./+:-]+)(?:\s|$)",
            command,
        )

        fields.update({
            "event_type": "sudo_command",
            "username": username,
            "target_user": target_user,
            "tty": tty.strip(),
            "outcome": "accepted",
            "command": "[REDACTED]",
            "command_executable": (
                executable.group(1)
                if executable else None
            ),
            "command_arguments_redacted": True,
        })
        return fields

    # Session opened.
    match = re.match(
        r"^pam_unix\(sudo:session\): "
        r"session opened for user "
        r"([^()\s]+)"
        r"(?:\(uid=([0-9]+)\))?"
        r" by ([^()\s]+)"
        r"(?:\(uid=([0-9]+)\))?",
        message,
    )

    if match:
        target, target_uid, actor, actor_uid = match.groups()

        fields.update({
            "event_type": "sudo_session_opened",
            "outcome": "success",
            "username": actor,
            "target_user": target,
            "target_uid": target_uid,
            "actor_uid": actor_uid,
        })
        return fields

    # Session closed.
    match = re.match(
        r"^pam_unix\(sudo:session\): "
        r"session closed for user ([^()\s]+)",
        message,
    )

    if match:
        fields.update({
            "event_type": "sudo_session_closed",
            "target_user": match.group(1),
        })
        return fields

    return fields
