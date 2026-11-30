import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Detection:
    rule_id: str
    severity: str
    indicators: tuple[str, ...]


PATTERNS = {
    "encoded_command": (
        r"\b(?:powershell|pwsh)(?:\.exe)?\b"
        r"[^\r\n;|]{0,300}\s-"
        r"(?:encodedcommand|enc)\b"
    ),

    "download": (
        r"\bInvoke-WebRequest\b[^\r\n;|]{0,500}-OutFile\b"
        r"|\bInvoke-RestMethod\b[^\r\n;|]{0,500}-Method\s+['\"]?GET\b"
        r"|\bStart-BitsTransfer\b"
        r"|(?:\.DownloadString|\.DownloadFile)\s*\("
    ),

    "execution": (
        r"\b(?:Invoke-Expression|iex)\b"
        r"|\[ScriptBlock\]\s*::\s*Create\s*\("
    ),

    "defender": (
        r"\b(?:Set-MpPreference|Add-MpPreference)\b"
        r"[^\r\n;|]{0,500}"
        r"-(?:DisableRealtimeMonitoring|"
        r"DisableBehaviorMonitoring|"
        r"DisableScriptScanning|"
        r"ExclusionPath|ExclusionProcess)\b"
    ),

    "logging": (
        r"\b(?:Set-ItemProperty|New-ItemProperty|"
        r"Remove-ItemProperty)\b"
        r"[^\r\n;|]{0,500}"
        r"\b(?:EnableScriptBlockLogging|"
        r"EnableModuleLogging)\b"
    ),
}


COMPILED = {
    name: re.compile(pattern, re.IGNORECASE)
    for name, pattern in PATTERNS.items()
}


def remove_line_comments(script):
    # Conservative handling of comment-only lines.
    # Inline comments require a proper PowerShell parser.
    return "\n".join(
        line
        for line in script.splitlines()
        if not line.lstrip().startswith("#")
    )


def detect_powershell(script):
    if not isinstance(script, str) or not script.strip():
        return ()

    script = remove_line_comments(script)

    matches = {
        name: bool(pattern.search(script))
        for name, pattern in COMPILED.items()
    }

    detections = []

    def add(rule_id, severity, *indicators):
        detections.append(
            Detection(
                rule_id=rule_id,
                severity=severity,
                indicators=indicators,
            )
        )

    if matches["encoded_command"]:
        add(
            "powershell_encoded_command_v1",
            "medium",
            "encoded_command",
        )

    if matches["download"]:
        add(
            "powershell_download_v1",
            "medium",
            "network_download",
        )

    if matches["defender"]:
        add(
            "powershell_defender_tamper_v1",
            "high",
            "defender_configuration_change",
        )

    if matches["logging"]:
        add(
            "powershell_logging_tamper_v1",
            "high",
            "logging_configuration_change",
        )

    if matches["download"] and matches["execution"]:
        add(
            "powershell_download_execute_v1",
            "high",
            "network_download",
            "dynamic_code_execution",
        )

    return tuple(detections)
