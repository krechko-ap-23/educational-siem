from app.powershell_normalizer import normalize_powershell_event
from app.openssh_normalizer import normalize_openssh_event
from ipaddress import ip_address


NORMALIZER_VERSION = 1

SECURITY_EVENT_TYPES = {
    4624: "authentication_success",
    4625: "authentication_failure",
    4634: "session_end",
    4648: "explicit_credentials_logon",
    4672: "privileged_logon",
    4688: "process_creation",
    4689: "process_termination",
    4717: "user_right_granted",
    4718: "user_right_removed",
    4720: "user_created",
    4726: "user_deleted",
    4732: "group_member_added",
    4733: "group_member_removed",
    4740: "account_locked",
    4798: "user_groups_enumerated",
    4799: "group_members_enumerated",
    4907: "object_audit_settings_changed",
    5379: "credential_manager_read",
    4616: "system_time_changed",
    1100: "event_logging_stopped",
    1101: "audit_events_dropped",
    1102: "audit_log_cleared",
}

SYSTEM_EVENT_TYPES = {
    7000: "service_start_failed",
    7031: "service_unexpected_termination",
    7034: "service_unexpected_termination",
    7040: "service_start_type_changed",
    7045: "service_installed",
}


def clean(value):
    if not isinstance(value, str):
        return None

    value = value.strip()

    if value in ("", "-"):
        return None

    return value


def parse_integer(value):
    if isinstance(value, bool):
        return None

    if not isinstance(value, (str, int)):
        return None

    try:
        return int(value)
    except (ValueError, TypeError):
        return None


def parse_ip(value):
    value = clean(value)

    if value is None:
        return None

    try:
        address = ip_address(value)

        if address.is_unspecified:
            return None

        mapped = getattr(address, "ipv4_mapped", None)

        return str(mapped or address)

    except ValueError:
        return None


def normalize_windows_event(source, payload):
    if source == "windows.openssh":
        return normalize_openssh_event(payload)

    if source == "windows.powershell":
        return normalize_powershell_event(payload)

    result = dict(payload)

    if source not in (
        "windows.security",
        "windows.system",
    ):
        return result

    event_id = parse_integer(payload.get("event_id"))
    provider = payload.get("provider")
    channel = payload.get("log_name")

    if source == "windows.security":
        if channel != "Security":
            return result

        expected_provider = (
            "Microsoft-Windows-Eventlog"
            if event_id in (1100, 1101, 1102)
            else "Microsoft-Windows-Security-Auditing"
        )

        if provider != expected_provider:
            return result

        event_type = SECURITY_EVENT_TYPES.get(event_id)

    else:
        if channel != "System":
            return result

        if provider != "Service Control Manager":
            return result

        event_type = SYSTEM_EVENT_TYPES.get(event_id)

    if event_type is None:
        return result

    data = payload.get("event_data")

    if not isinstance(data, dict):
        data = {}

    result["event_type"] = event_type
    result["os"] = "windows"
    result["normalizer_version"] = NORMALIZER_VERSION
    result.setdefault("synthetic", False)

    def put(key, value):
        if value is not None:
            result[key] = value

    def copy(key, raw_key):
        put(key, clean(data.get(raw_key)))

    # Account information
    copy("actor_username", "SubjectUserName")
    copy("actor_domain", "SubjectDomainName")
    copy("actor_sid", "SubjectUserSid")
    copy("target_username", "TargetUserName")
    copy("target_domain", "TargetDomainName")
    copy("target_sid", "TargetUserSid")

    if event_id in (4732, 4733):
        copy("group_name", "TargetUserName")
        copy("group_sid", "TargetSid")
        copy("member_sid", "MemberSid")
        copy("member_name", "MemberName")
    else:
        put(
            "username",
            clean(data.get("TargetUserName"))
            or clean(data.get("SubjectUserName")),
        )

        put(
            "domain",
            clean(data.get("TargetDomainName"))
            or clean(data.get("SubjectDomainName")),
        )

    # Network and authentication information
    put("src_ip", parse_ip(data.get("IpAddress")))

    port = parse_integer(data.get("IpPort"))

    if port is not None and 1 <= port <= 65535:
        result["src_port"] = port

    put(
        "logon_type",
        parse_integer(data.get("LogonType")),
    )

    copy("logon_id", "TargetLogonId")
    copy("actor_logon_id", "SubjectLogonId")
    copy("workstation", "WorkstationName")

    copy(
        "authentication_package",
        "AuthenticationPackageName",
    )

    if source == "windows.security":
        if event_id == 4624:
            result["outcome"] = "success"

        elif event_id == 4625:
            result["outcome"] = "failure"

            copy("status_code", "Status")
            copy("substatus_code", "SubStatus")
            copy("failure_reason", "FailureReason")

    # Processes
    put(
        "process_name",
        clean(data.get("NewProcessName"))
        or clean(data.get("ProcessName")),
    )

    copy("parent_process_name", "ParentProcessName")
    copy("command_line", "CommandLine")
    copy("process_id", "NewProcessId")

    if event_id == 4688:
        copy("parent_process_id", "ProcessId")
    else:
        put(
            "process_id",
            clean(data.get("NewProcessId"))
            or clean(data.get("ProcessId")),
        )

    copy("integrity_level", "MandatoryLabel")
    copy("token_elevation_type", "TokenElevationType")

    # Privileges and audited objects
    privileges = clean(data.get("PrivilegeList"))

    if privileges:
        result["privileges"] = privileges.split()

    put(
        "user_right",
        clean(data.get("AccessGranted"))
        or clean(data.get("AccessRemoved")),
    )

    put(
        "target_sid",
        clean(data.get("TargetSid"))
        or clean(data.get("TargetUserSid")),
    )

    copy("object_name", "ObjectName")
    copy("object_type", "ObjectType")

    # Services
    if source == "windows.system":
        put(
            "service_name",
            clean(data.get("ServiceName"))
            or clean(data.get("param1")),
        )

        copy("service_image_path", "ImagePath")
        copy("service_account", "AccountName")
        copy("service_type", "ServiceType")
        copy("service_start_type", "StartType")

        if event_id == 7040:
            copy("previous_start_type", "param2")
            copy("new_start_type", "param3")
            copy("service_short_name", "param4")

    return result
