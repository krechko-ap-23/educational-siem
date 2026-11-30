from app.rule_catalog import RULES_BY_ID


AUDIT_SIGNATURES = {
    "siem_identity_change": (
        "linux_identity_change_v1",
        "identity_management",
        (
            "/etc/passwd",
            "/etc/shadow",
            "/etc/group",
            "/etc/gshadow",
        ),
        (),
    ),
    "siem_sudo_config": (
        "linux_sudo_config_change_v1",
        "privilege_configuration",
        ("/etc/sudoers",),
        ("/etc/sudoers.d",),
    ),
    "siem_ssh_config": (
        "linux_ssh_config_change_v1",
        "ssh_configuration",
        ("/etc/ssh/sshd_config",),
        ("/etc/ssh/sshd_config.d",),
    ),
    "siem_systemd_config": (
        "linux_systemd_config_change_v1",
        "service_configuration",
        (),
        ("/etc/systemd/system",),
    ),
    "siem_audit_config": (
        "linux_audit_config_change_v1",
        "audit_configuration",
        (),
        ("/etc/audit",),
    ),
}


def path_matches(path, files, directories):
    if not isinstance(path, str):
        return False

    if not path.startswith("/"):
        return False

    if "\x00" in path or ".." in path.split("/"):
        return False

    if path in files:
        return True

    return any(
        path == directory
        or path.startswith(directory + "/")
        for directory in directories
    )


def matching_rules(source, payload):
    if source != "linux.auditd":
        return []

    if not isinstance(payload, dict):
        return []

    if payload.get("synthetic") is not False:
        return []

    if payload.get("service") != "auditd":
        return []

    if payload.get("event_type") != "file_change":
        return []

    if payload.get("outcome") != "success":
        return []

    key = payload.get("audit_key")

    if not isinstance(key, str):
        return []

    signature = AUDIT_SIGNATURES.get(key)

    if signature is None:
        return []

    rule_id, category, files, directories = signature

    if payload.get("audit_category") != category:
        return []

    paths = payload.get("paths")

    if not isinstance(paths, list):
        return []

    if not any(
        path_matches(path, files, directories)
        for path in paths
    ):
        return []

    return [RULES_BY_ID[rule_id]]
