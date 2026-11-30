import hashlib
import json

from collections import defaultdict, deque

from app.nginx_detection import (
    classify_nginx_event,
    NGINX_ACCESS_DENIED,
    NGINX_SERVER_ERRORS,
    NGINX_WEB_SCAN,
    NGINX_SUSPICIOUS,
    WINDOW_SECONDS,
    REQUEST_THRESHOLD,
    DISTINCT_PATH_THRESHOLD,
)


def event_identity(event):
    log_id = event.payload.get("docker_log_id")

    if isinstance(log_id, str) and log_id:
        return (
            str(event.agent_id),
            "docker_log",
            log_id,
        )

    return (
        str(event.agent_id),
        "event",
        str(event.id),
    )


def subject_key(event):
    digest = hashlib.sha256(
        json.dumps(
            event_identity(event)
        ).encode("utf-8")
    ).hexdigest()

    return f"nginx:{digest}"


def find_nginx_groups(rows):
    groups = []
    streams = defaultdict(list)
    seen = set()

    def emit(server_id, rule_id, anchor, evidence):
        key = (
            server_id,
            rule_id,
            subject_key(anchor),
        )

        groups.append((key, list(evidence)))

    ordered = sorted(
        rows,
        key=lambda row: (
            row[0].received_at,
            str(row[0].id),
        ),
    )

    for event, server_id in ordered:
        data = classify_nginx_event(
            event.source,
            event.payload,
        )

        if data is None:
            continue

        identity = (
            server_id,
            event_identity(event),
        )

        if identity in seen:
            continue

        seen.add(identity)

        if data["indicators"]:
            emit(
                server_id,
                NGINX_SUSPICIOUS,
                event,
                [event],
            )

        if data["access_denied"]:
            key = (
                server_id,
                NGINX_ACCESS_DENIED,
                data["src_ip"],
            )

            streams[key].append((event, data))

        if data["server_error"]:
            key = (
                server_id,
                NGINX_SERVER_ERRORS,
                data["container_name"],
            )

            streams[key].append((event, data))

        if data["scan_candidate"]:
            key = (
                server_id,
                NGINX_WEB_SCAN,
                data["src_ip"],
            )

            streams[key].append((event, data))

    for key, records in streams.items():
        server_id, rule_id, _ = key

        records.sort(
            key=lambda item: (
                item[0].occurred_at,
                str(item[0].id),
            )
        )

        window = deque()
        episode_reported = False
        previous = None

        for event, data in records:

            if previous is not None:
                gap = (
                    event.occurred_at
                    - previous.occurred_at
                ).total_seconds()

                if gap > WINDOW_SECONDS:
                    window.clear()
                    episode_reported = False

            previous = event

            if episode_reported:
                continue

            while window:
                age = (
                    event.occurred_at
                    - window[0][0].occurred_at
                ).total_seconds()

                if age <= WINDOW_SECONDS:
                    break

                window.popleft()

            window.append((event, data))

            if rule_id == NGINX_WEB_SCAN:
                distinct = {}

                for item, fields in window:
                    distinct.setdefault(
                        fields["path"], item
                    )

                if len(distinct) < DISTINCT_PATH_THRESHOLD:
                    continue

                evidence = list(distinct.values())

            else:
                if len(window) < REQUEST_THRESHOLD:
                    continue

                evidence = [
                    item for item, _ in window
                ]

            emit(
                server_id,
                rule_id,
                event,
                evidence,
            )

            episode_reported = True
            window.clear()

    return groups
