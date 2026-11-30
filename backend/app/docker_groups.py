from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from app.docker_detection import (
    classify_docker_event,
    RESTART_BURST_RULE,
)


RESTART_THRESHOLD = 3
RESTART_WINDOW_NS = 300 * 1_000_000_000

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


@dataclass(frozen=True)
class DockerGroup:
    rule_id: str
    server_id: object
    container_id: str
    window_start: datetime
    window_end: datetime
    evidence_ids: tuple

    @property
    def event_count(self):
        return len(self.evidence_ids)

    @property
    def subject_key(self):
        return f"container:{self.container_id}"


def timestamp_ns(event):
    return event.payload["docker_time_ns"]


def make_group(rule_id, server_id, events):
    ordered = sorted(
        events,
        key=lambda event: (
            timestamp_ns(event),
            str(event.id),
        ),
    )

    return DockerGroup(
        rule_id=rule_id,
        server_id=server_id,
        container_id=ordered[0].payload["container_id"],
        window_start=ordered[0].occurred_at,
        window_end=ordered[-1].occurred_at,
        evidence_ids=tuple(
            str(event.id)
            for event in ordered
        ),
    )


def restart_groups(server_id, events):
    ordered = sorted(
        events,
        key=lambda event: (
            timestamp_ns(event),
            str(event.id),
        ),
    )

    ranges = []
    left = 0

    for right, event in enumerate(ordered):
        current_ns = timestamp_ns(event)

        while (
            current_ns - timestamp_ns(ordered[left])
            > RESTART_WINDOW_NS
        ):
            left += 1

        if right - left + 1 < RESTART_THRESHOLD:
            continue

        if ranges and left <= ranges[-1][1]:
            ranges[-1][1] = right
        else:
            ranges.append([left, right])

    return [
        make_group(
            RESTART_BURST_RULE,
            server_id,
            ordered[start:end + 1],
        )
        for start, end in ranges
    ]


def find_docker_groups(rows):
    candidates = []

    for event, server_id in rows:
        rule_id = classify_docker_event(
            event.source,
            event.payload,
        )

        if rule_id is None or server_id is None:
            continue

        expected_time = EPOCH + timedelta(
            microseconds=timestamp_ns(event) // 1000
        )

        if event.occurred_at != expected_time:
            continue

        candidates.append(
            (event, server_id, rule_id)
        )

    candidates.sort(
        key=lambda row: (
            row[0].received_at,
            str(row[0].id),
        )
    )

    seen = set()
    groups = []
    restarts = defaultdict(list)

    for event, server_id, rule_id in candidates:
        payload = event.payload

        identity = (
            server_id,
            payload["docker_event_id"],
        )

        if identity in seen:
            continue

        seen.add(identity)

        if rule_id == RESTART_BURST_RULE:
            key = (
                server_id,
                payload["container_id"],
            )

            restarts[key].append(event)

        else:
            groups.append(
                make_group(
                    rule_id,
                    server_id,
                    [event],
                )
            )

    for (server_id, _), events in restarts.items():
        groups.extend(
            restart_groups(server_id, events)
        )

    return sorted(
        groups,
        key=lambda group: (
            group.window_start,
            group.rule_id,
            str(group.server_id),
            group.container_id,
            group.evidence_ids,
        ),
    )
