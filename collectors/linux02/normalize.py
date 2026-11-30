import re


ACCESS_PATTERN = re.compile(
    r'^(?P<src_ip>\S+) - \S+ '
    r'\[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) HTTP/[^"]+" '
    r'(?P<status>\d{3})\b'
)

ERROR_PATTERN = re.compile(
    r'^\d{4}/\d{2}/\d{2} .*?\[(?:error|crit|alert|emerg|warn)\]'
)


def redact_query(message):
    if "?" not in message:
        return message

    return message.split("?", 1)[0] + "?[REDACTED]"


def normalize_nginx_log(message):
    match = ACCESS_PATTERN.match(message)

    if match:
        fields = match.groupdict()

        target = fields["path"]
        path = target.split("?", 1)[0]
        query_redacted = "?" in target

        return {
            "source": "nginx.access",
            "severity": "info",
            "message": (
                f'Nginx {fields["method"]} '
                f'{path} -> {fields["status"]}'
            ),
            "payload": {
                "event_type": "http_request",
                "service": "nginx",
                "src_ip": fields["src_ip"],
                "http_method": fields["method"],
                "url_path": path,
                "status_code": int(fields["status"]),
                "query_redacted": query_redacted,
                "synthetic": False,
            },
        }

    safe_message = redact_query(message)

    if ERROR_PATTERN.match(message):
        return {
            "source": "nginx.error",
            "severity": "error",
            "message": safe_message[:1000],
            "payload": {
                "event_type": "nginx_error",
                "service": "nginx",
                "query_redacted": "?" in message,
                "synthetic": False,
            },
        }

    return {
        "source": "docker.container",
        "severity": "info",
        "message": safe_message[:1000],
        "payload": {
            "event_type": "container_log",
            "service": "nginx",
            "query_redacted": "?" in message,
            "synthetic": False,
        },
    }
