from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256

from app.rule_catalog import RULES_BY_ID, WINDOWS_SIGNATURES
from app.linux_audit_detection import AUDIT_SIGNATURES


IP = "192.0.2.10"
USER_SID = "S-1-5-21-100-200-300-1001"


def windows_event(event_id, source="windows.security", data=None):
    if source == "windows.system":
        provider = "Service Control Manager"
        channel = "System"
    else:
        provider = (
            "Microsoft-Windows-Eventlog"
            if event_id in (1100, 1101, 1102)
            else "Microsoft-Windows-Security-Auditing"
        )
        channel = "Security"

    return {
        "event_id": event_id,
        "record_id": 1,
        "provider": provider,
        "log_name": channel,
        "event_data": data or {
            "TargetUserName": "lab-user",
            "TargetDomainName": "LAB",
            "TargetUserSid": USER_SID,
        },
        "synthetic": False,
    }


def sudo_event(event_type, outcome, **extra):
    return {
        "service": "sudo",
        "identifier": "sudo",
        "journal_stream": "sudo",
        "event_type": event_type,
        "outcome": outcome,
        "username": "lab-user",
        "synthetic": False,
        **extra,
    }


def nginx_event(status, path="/lab/index.html"):
    return {
        "service": "nginx",
        "event_type": "http_request",
        "status_code": status,
        "src_ip": IP,
        "url_path": path,
        "path": path,
        "method": "GET",
        "container_name": "lab-nginx",
        "synthetic": False,
    }


def docker_event(action, **extra):
    return {
        "service": "docker",
        "event_type": "container_lifecycle",
        "action": action,
        "container_name": "lab-container",
        "synthetic": False,
        **extra,
    }


def powershell_event(script):
    return {
        "event_id": 4104,
        "record_id": 1,
        "provider": "Microsoft-Windows-PowerShell",
        "log_name": "Microsoft-Windows-PowerShell/Operational",
        "synthetic": False,
        "event_data": {
            "ScriptBlockText": script,
            "ScriptBlockId": (
                "00000000-0000-4000-8000-000000000001"
            ),
            "MessageNumber": "1",
            "MessageTotal": "1",
            "Path": "C:\\Lab\\training.ps1",
        },
    }


def prepare_fixture_payload(
    source, payload, occurred, identity, index
):
    result = deepcopy(payload)

    digest = sha256(
        f"{identity}:{index}".encode()
    ).hexdigest()

    if source == "linux.journald":
        result["journal_cursor"] = "lab-" + digest

    elif source == "nginx.access":
        result["docker_log_id"] = digest
        result.setdefault("service", "nginx")
        result.setdefault("event_type", "http_request")
        result.setdefault("container_name", "lab-nginx")
        result.setdefault(
            "url_path",
            result.get("path", "/lab/index.html"),
        )

    elif source == "docker.container":
        dt = datetime.fromisoformat(occurred)
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        delta = dt - epoch

        result["docker_time_ns"] = (
            (delta.days * 86400 + delta.seconds)
            * 1_000_000_000
            + delta.microseconds * 1000
        )

        result["container_id"] = sha256(
            f"{identity}:container".encode()
        ).hexdigest()

        result["docker_event_id"] = digest
        result["docker_log_id"] = digest

    elif source == "windows.powershell":
        result["event_data"]["ScriptBlockId"] = identity

    return result


def all_extra_scenarios(Scenario):
    items = {}

    def add_pair(
        rule_id, source, positive, negative, prefix=None
    ):
        rule = RULES_BY_ID[rule_id]
        prefix = prefix or rule_id.removesuffix("_v1")

        for suffix, payloads, expected in (
            ("positive", positive, 1),
            ("negative", negative, 0),
        ):
            scenario_id = f"{prefix}_{suffix}"
            count = len(payloads)

            items[scenario_id] = Scenario(
                id=scenario_id,
                title=(
                    rule.title + (
                        ": срабатывание"
                        if expected
                        else ": контроль"
                    )
                ),
                offsets=tuple(
                    index * 10 for index in range(count)
                ),
                ips=(IP,) * count,
                expected_windows=expected,
                rule_id=rule_id,
                method=rule.method,
                source=source,
                payloads=tuple(payloads),
            )

    # WINDOWS SIGNATURES

    for rule in WINDOWS_SIGNATURES:
        if rule.id == "windows_user_created_v1":
            continue

        positive = windows_event(
            rule.event_id, rule.source
        )

        negative = windows_event(
            7000 if rule.source == "windows.system" else 4624,
            rule.source,
        )

        if rule.group_sid:
            positive["event_data"]["TargetSid"] = rule.group_sid
            positive["event_data"]["MemberSid"] = USER_SID

            negative = deepcopy(positive)
            negative["event_data"]["TargetSid"] = "S-1-5-32-545"

        add_pair(
            rule.id, rule.source,
            [positive], [negative],
        )

    # LINUX SUDO

    root = sudo_event(
        "sudo_command",
        "accepted",
        target_user="root",
        command="/usr/bin/id",
    )

    denied = sudo_event(
        "sudo_access_denied", "denied"
    )

    failure = sudo_event(
        "sudo_authentication_failure", "failure"
    )

    session = sudo_event(
        "sudo_session_opened",
        "success",
        target_user="root",
        target_uid=0,
    )

    add_pair(
        "linux_sudo_root_command_v1",
        "linux.journald",
        [root],
        [dict(root, target_user="lab-user")],
    )

    add_pair(
        "linux_sudo_access_denied_v1",
        "linux.journald",
        [denied],
        [dict(denied, outcome="allowed")],
    )

    add_pair(
        "linux_sudo_failed_auth_v1",
        "linux.journald",
        [failure] * 3,
        [failure] * 2,
    )

    add_pair(
        "linux_sudo_failed_then_root_v1",
        "linux.journald",
        [failure] * 3 + [session],
        [failure] * 2 + [session],
    )

    # AUDITD

    for key, signature in AUDIT_SIGNATURES.items():
        rule_id, category, files, directories = signature

        path = (
            files[0] if files
            else directories[0] + "/lab.conf"
        )

        payload = {
            "service": "auditd",
            "event_type": "file_change",
            "outcome": "success",
            "audit_key": key,
            "audit_category": category,
            "paths": [path],
            "username": "lab-user",
            "synthetic": False,
        }

        add_pair(
            rule_id,
            "linux.auditd",
            [payload],
            [dict(payload, paths=["/tmp/siem-lab.txt"])],
        )

    # NGINX

    add_pair(
        "nginx_http_access_denied_burst_v1",
        "nginx.access",
        [nginx_event(403)] * 5,
        [nginx_event(403)] * 4,
    )

    add_pair(
        "nginx_http_5xx_burst_v1",
        "nginx.access",
        [nginx_event(500)] * 5,
        [nginx_event(500)] * 4,
    )

    add_pair(
        "nginx_web_scan_v1",
        "nginx.access",
        [
            nginx_event(404, f"/lab/resource-{i}")
            for i in range(5)
        ],
        [nginx_event(404)] * 5,
    )

    add_pair(
        "nginx_suspicious_request_v1",
        "nginx.access",
        [nginx_event(404, "/lab/.env")],
        [nginx_event(200)],
    )

    # DOCKER

    add_pair(
        "docker_container_created_v1",
        "docker.container",
        [docker_event("create")],
        [docker_event("start")],
    )

    add_pair(
        "docker_container_destroyed_v1",
        "docker.container",
        [docker_event("destroy")],
        [docker_event("stop")],
    )

    add_pair(
        "docker_container_abnormal_exit_v1",
        "docker.container",
        [docker_event("die", exit_code=1)],
        [docker_event("die", exit_code=0)],
    )

    add_pair(
        "docker_container_restart_burst_v1",
        "docker.container",
        [docker_event("restart")] * 3,
        [docker_event("restart")] * 2,
    )

    # POWERSHELL
    # Это текстовые признаки для проверки детектора.
    # Команды не выполняются.

    scripts = {
        "powershell_encoded_command_v1":
            "Write-Output 'powershell.exe -EncodedCommand'",

        "powershell_download_v1":
            "Write-Output 'Invoke-WebRequest -OutFile'",

        "powershell_defender_tamper_v1":
            "Write-Output 'Set-MpPreference -DisableRealtimeMonitoring'",

        "powershell_logging_tamper_v1":
            "Write-Output 'Set-ItemProperty EnableScriptBlockLogging'",

        "powershell_download_execute_v1":
            "Write-Output 'Invoke-WebRequest -OutFile'; "
            "Write-Output 'Invoke-Expression'",
    }

    for rule_id, script in scripts.items():
        add_pair(
            rule_id,
            "windows.powershell",
            [powershell_event(script)],
            [powershell_event("Write-Output 'SIEM training'")],
        )

    # Additional 4688 process-detection experiments.

    positive = windows_event(
        4688,
        data={
            "NewProcessName": "C:\\Lab\\powershell.exe",
            "CommandLine": "powershell.exe -EncodedCommand",
        },
    )

    negative = deepcopy(positive)
    negative["event_data"]["CommandLine"] = (
        "powershell.exe -NoProfile"
    )

    add_pair(
        "powershell_encoded_command_v1",
        "windows.security",
        [positive],
        [negative],
        prefix="powershell_encoded_process",
    )

    return items
