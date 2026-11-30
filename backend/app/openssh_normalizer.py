import re
from ipaddress import ip_address


AUTH_PATTERN = re.compile(
    r"^(Accepted|Failed) (\S+) for "
    r"(?:invalid user )?(.+?) "
    r"from (\S+) port (\d+) ssh2"
    r"(?:: .+)?$"
)

INVALID_USER_PATTERN = re.compile(
    r"^Invalid user (.+?) from (\S+) port (\d+)$"
)


def network_fields(address, port):
    try:
        address = ip_address(address)
        port = int(port)

        if address.is_unspecified:
            return None

        if not 1 <= port <= 65535:
            return None

        mapped = getattr(address, "ipv4_mapped", None)

        return {
            "src_ip": str(mapped or address),
            "src_port": port,
        }

    except (ValueError, TypeError):
        return None


def normalize_openssh_event(payload):
    result = dict(payload)

    if payload.get("provider") != "OpenSSH":
        return result

    if payload.get("log_name") != "OpenSSH/Operational":
        return result

    data = payload.get("event_data")

    if not isinstance(data, dict):
        return result

    if data.get("process") != "sshd":
        return result

    message = data.get("payload")

    if not isinstance(message, str):
        return result

    message = message.strip()

    if not message:
        return result

    result["service"] = "ssh"
    result["os"] = "windows"
    result["openssh_normalizer_version"] = 1
    result.setdefault("synthetic", False)

    # Recompute derived authentication fields.
    for field in (
        "event_type",
        "outcome",
        "username",
        "src_ip",
        "src_port",
        "auth_method",
    ):
        result.pop(field, None)

    result["event_type"] = "ssh_log"

    match = AUTH_PATTERN.fullmatch(message)

    if match:
        action, method, username, address, port = match.groups()

        network = network_fields(address, port)

        if network is None:
            return result

        success = action == "Accepted"

        result.update(network)

        result.update({
            "event_type": (
                "authentication_success"
                if success
                else "authentication_failure"
            ),
            "outcome": "success" if success else "failure",
            "username": username,
            "auth_method": method,
        })

        return result

    match = INVALID_USER_PATTERN.fullmatch(message)

    if match:
        username, address, port = match.groups()

        network = network_fields(address, port)

        if network is not None:
            result.update(network)
            result["username"] = username
            result["event_type"] = "ssh_invalid_user"

        return result

    if message.startswith("Connection closed"):
        result["event_type"] = "ssh_connection_closed"

    elif message.startswith("Disconnected"):
        result["event_type"] = "ssh_disconnected"

    elif message.startswith("Server listening on"):
        result["event_type"] = "ssh_server_listening"

    return result
