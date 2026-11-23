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


def normalize_nginx_log(message):
    match = ACCESS_PATTERN.match(message)

    if match:
        fields = match.groupdict()
        return {
            "source": "nginx.access",
            "severity": "info",
            "message": (
                f'Nginx {fields["method"]} '
                f'{fields["path"]} -> {fields["status"]}'
            ),
            "payload": {
                "event_type": "http_request",
                "service": "nginx",
                "src_ip": fields["src_ip"],
                "http_method": fields["method"],
                "url_path": fields["path"],
                "status_code": int(fields["status"]),
                "synthetic": False,
            },
        }

    if ERROR_PATTERN.match(message):
        return {
            "source": "nginx.error",
            "severity": "error",
            "message": message[:1000],
            "payload": {
                "event_type": "nginx_error",
                "service": "nginx",
                "synthetic": False,
            },
        }

    return {
        "source": "docker.container",
        "severity": "info",
        "message": message[:1000],
        "payload": {
            "event_type": "container_log",
            "service": "nginx",
            "synthetic": False,
        },
    }
