from ipaddress import ip_address
from urllib.parse import unquote


NGINX_ACCESS_DENIED = "nginx_http_access_denied_burst_v1"
NGINX_SERVER_ERRORS = "nginx_http_5xx_burst_v1"
NGINX_WEB_SCAN = "nginx_web_scan_v1"
NGINX_SUSPICIOUS = "nginx_suspicious_request_v1"

WINDOW_SECONDS = 120
REQUEST_THRESHOLD = 5
DISTINCT_PATH_THRESHOLD = 5


def normalize_path(value):
    if not isinstance(value, str):
        return None

    if not value.startswith("/"):
        return None

    if len(value) > 8192:
        return None

    path = value.split("?", 1)[0]

    return unquote(path)


def suspicious_indicators(path):
    indicators = []

    decoded = unquote(path)
    decoded = decoded.replace("\\", "/")
    segments = decoded.casefold().split("/")

    if ".." in segments:
        indicators.append("path_traversal")

    if any(
        segment == ".env"
        or segment.startswith(".env.")
        for segment in segments
    ):
        indicators.append("environment_file")

    if ".git" in segments:
        indicators.append("git_repository")

    return indicators


def classify_nginx_event(source, payload):
    if source != "nginx.access":
        return None

    if not isinstance(payload, dict):
        return None

    if payload.get("synthetic") is not False:
        return None

    if payload.get("service") != "nginx":
        return None

    if payload.get("event_type") != "http_request":
        return None

    address = payload.get("src_ip")

    if not isinstance(address, str):
        return None

    try:
        address = str(ip_address(address))
    except ValueError:
        return None

    status = payload.get("status_code")

    if type(status) is not int:
        return None

    if not 100 <= status <= 599:
        return None

    path = normalize_path(payload.get("url_path"))

    if path is None:
        return None

    container = payload.get("container_name")

    if not isinstance(container, str) or not container.strip():
        return None

    return {
        "src_ip": address,
        "status_code": status,
        "path": path,
        "container_name": container,
        "access_denied": status in (401, 403),
        "server_error": 500 <= status <= 599,
        "scan_candidate": status in (403, 404),
        "indicators": suspicious_indicators(path),
    }
