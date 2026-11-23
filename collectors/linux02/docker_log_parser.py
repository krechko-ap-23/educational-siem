from datetime import datetime
from normalize import normalize_nginx_log


def parse_docker_log_line(line, container_name="siem-nginx"):
    line = line.strip()

    if not line:
        return None

    try:
        timestamp, message = line.split(" ", 1)

        occurred_at = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )

        if occurred_at.tzinfo is None:
            return None

    except ValueError:
        return None

    event = normalize_nginx_log(message)

    event["occurred_at"] = occurred_at.isoformat()

    event["payload"]["container_name"] = container_name
    event["payload"]["docker_timestamp"] = timestamp

    return event
