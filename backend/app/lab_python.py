from collections import defaultdict
from datetime import datetime
from types import SimpleNamespace
from uuid import UUID

from app.rule_catalog import (
    WINDOWS_SIGNATURES,
    LINUX_SUDO_RULES,
    LINUX_AUDIT_RULES,
    NGINX_SECURITY_RULES,
    DOCKER_RULES,
    POWERSHELL_RULES,
)

from app.windows_security_correlate import (
    matching_rules as windows_matching,
)
from app.linux_sudo_groups import find_sudo_groups
from app.linux_audit_detection import (
    matching_rules as audit_matching,
)
from app.nginx_groups import find_nginx_groups
from app.docker_groups import find_docker_groups

from app.powershell_normalizer import normalize_powershell_event
from app.powershell_assembler import assemble_script_block
from app.powershell_detection import detect_powershell
from app.powershell_process_detection import detect_encoded_process


WINDOWS_IDS = {
    rule.id for rule in WINDOWS_SIGNATURES
} - {"windows_user_created_v1"}

SUDO_IDS = {rule.id for rule in LINUX_SUDO_RULES}
AUDIT_IDS = {rule.id for rule in LINUX_AUDIT_RULES}
NGINX_IDS = {rule.id for rule in NGINX_SECURITY_RULES}
DOCKER_IDS = {rule.id for rule in DOCKER_RULES}
POWERSHELL_IDS = {rule.id for rule in POWERSHELL_RULES}

PYTHON_RULES = (
    WINDOWS_IDS
    | SUDO_IDS
    | AUDIT_IDS
    | NGINX_IDS
    | DOCKER_IDS
    | POWERSHELL_IDS
)


def object_rows(events):
    return [
        (
            SimpleNamespace(
                id=UUID(event["id"]),
                agent_id=UUID(event["agent_id"]),
                source=event["source"],
                occurred_at=datetime.fromisoformat(
                    event["occurred_at"]
                ),
                received_at=datetime.fromisoformat(
                    event["received_at"]
                ),
                payload=event["payload"],
            ),
            UUID(event["server_id"]),
        )
        for event in events
    ]


def window(server_id, evidence):
    return {
        "server_id": str(server_id),
        "src_ip": evidence[0].payload.get("src_ip"),
        "window_start": min(
            event.occurred_at for event in evidence
        ).isoformat(),
        "window_end": max(
            event.occurred_at for event in evidence
        ).isoformat(),
        "event_count": len(evidence),
        "evidence_ids": [
            str(event.id) for event in evidence
        ],
    }


def powershell_windows(rule_id, rows):
    result = []
    groups = defaultdict(list)

    for event, server_id in rows:
        if (
            rule_id == "powershell_encoded_command_v1"
            and detect_encoded_process(
                event.source, event.payload
            )
        ):
            result.append(window(server_id, [event]))

        if event.source != "windows.powershell":
            continue

        payload = normalize_powershell_event(event.payload)

        if (
            payload.get("event_type") != "powershell_script_block"
            or payload.get("synthetic") is not False
            or not payload.get("script_block_id")
        ):
            continue

        key = (
            server_id,
            event.agent_id,
            payload["script_block_id"],
        )

        groups[key].append(event)

    for key, events in groups.items():
        assembly = assemble_script_block(events)

        if assembly.status != "complete":
            continue

        if not any(
            detection.rule_id == rule_id
            for detection in detect_powershell(
                assembly.script_text
            )
        ):
            continue

        ids = set(assembly.evidence_ids)

        evidence = [
            event for event in events
            if str(event.id) in ids
        ]

        if evidence:
            result.append(window(key[0], evidence))

    return result


def evaluate_python_scenario(rule_id, events):
    rows = object_rows(events)

    if rule_id in WINDOWS_IDS or rule_id in AUDIT_IDS:
        matching = (
            windows_matching
            if rule_id in WINDOWS_IDS
            else audit_matching
        )

        return [
            window(server_id, [event])
            for event, server_id in rows
            if any(
                rule.id == rule_id
                for rule in matching(
                    event.source, event.payload
                )
            )
        ]

    if rule_id in SUDO_IDS or rule_id in NGINX_IDS:
        grouping = (
            find_sudo_groups
            if rule_id in SUDO_IDS
            else find_nginx_groups
        )

        return [
            window(key[0], evidence)
            for key, evidence in grouping(rows)
            if key[1] == rule_id
        ]

    if rule_id in DOCKER_IDS:
        by_id = {
            str(event.id): event
            for event, _ in rows
        }

        return [
            window(
                group.server_id,
                [
                    by_id[str(event_id)]
                    for event_id in group.evidence_ids
                ],
            )
            for group in find_docker_groups(rows)
            if group.rule_id == rule_id
        ]

    if rule_id in POWERSHELL_IDS:
        return powershell_windows(rule_id, rows)

    raise ValueError("Unsupported training rule")
