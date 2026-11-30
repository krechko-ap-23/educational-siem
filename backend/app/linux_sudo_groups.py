import hashlib
import json

from collections import defaultdict, deque

from app.linux_sudo_detection import (
    classify_sudo_event,
    SUDO_ROOT_COMMAND,
    SUDO_ACCESS_DENIED,
    SUDO_FAILED_AUTH,
    SUDO_FAILED_THEN_ROOT,
    FAILURE_THRESHOLD,
    FAILURE_WINDOW_SECONDS,
    SUCCESS_WINDOW_SECONDS,
)


def subject_key(event):
    identity = [
        str(event.agent_id),
        event.payload["journal_cursor"],
    ]

    digest = hashlib.sha256(
        json.dumps(identity).encode("utf-8")
    ).hexdigest()

    return f"sudo:{digest}"


def find_sudo_groups(rows):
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
        kind = classify_sudo_event(
            event.source,
            event.payload,
        )

        if kind is None:
            continue

        identity = (
            server_id,
            event.agent_id,
            event.payload["journal_cursor"],
        )

        if identity in seen:
            continue

        seen.add(identity)

        if kind == "root_command":
            emit(
                server_id, SUDO_ROOT_COMMAND,
                event, [event],
            )

        elif kind == "access_denied":
            emit(
                server_id, SUDO_ACCESS_DENIED,
                event, [event],
            )

        else:
            stream = (
                server_id,
                event.agent_id,
                event.payload["username"],
            )

            streams[stream].append((event, kind))

    for stream, records in streams.items():
        server_id = stream[0]

        records.sort(
            key=lambda item: (
                item[0].occurred_at,
                str(item[0].id),
            )
        )

        failures = deque(maxlen=FAILURE_THRESHOLD)
        threshold_reported = False
        pending = None
        last_failure = None

        for event, kind in records:

            if kind == "authentication_failure":

                if last_failure is not None:
                    gap = (
                        event.occurred_at
                        - last_failure.occurred_at
                    ).total_seconds()

                    if gap > FAILURE_WINDOW_SECONDS:
                        failures.clear()
                        threshold_reported = False

                last_failure = event

                while failures:
                    age = (
                        event.occurred_at
                        - failures[0].occurred_at
                    ).total_seconds()

                    if age <= FAILURE_WINDOW_SECONDS:
                        break

                    failures.popleft()

                failures.append(event)

                if len(failures) == FAILURE_THRESHOLD:
                    pending = list(failures)

                    if not threshold_reported:
                        emit(
                            server_id,
                            SUDO_FAILED_AUTH,
                            event,
                            failures,
                        )

                        threshold_reported = True

            elif kind == "root_session":

                if pending:
                    delay = (
                        event.occurred_at
                        - pending[-1].occurred_at
                    ).total_seconds()

                    if 0 < delay <= SUCCESS_WINDOW_SECONDS:
                        emit(
                            server_id,
                            SUDO_FAILED_THEN_ROOT,
                            event,
                            pending + [event],
                        )

                failures.clear()
                pending = None
                last_failure = None
                threshold_reported = False

    return groups
