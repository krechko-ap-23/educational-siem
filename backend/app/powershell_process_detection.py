import re
from ntpath import basename

from app.windows_normalizer import normalize_windows_event


RULE_ID = "powershell_encoded_command_v1"

ENCODED_OPTION = re.compile(
    r"(?:^|\s)-(?:EncodedCommand|enc|ec|e)(?=\s|:|$)",
    re.IGNORECASE,
)

POWERSHELL_PROCESSES = {
    "powershell.exe",
    "pwsh.exe",
}


def detect_encoded_process(source, payload):
    if source != "windows.security":
        return False

    if str(payload.get("event_id")) != "4688":
        return False

    if payload.get("provider") != \
            "Microsoft-Windows-Security-Auditing":
        return False

    if payload.get("log_name") != "Security":
        return False

    if payload.get("synthetic") is not False:
        return False

    data = payload.get("event_data")

    if not isinstance(data, dict):
        return False

    process = data.get("NewProcessName")
    command = data.get("CommandLine")

    if not isinstance(process, str):
        return False

    if not isinstance(command, str):
        return False

    name = basename(process).lower()

    if name not in POWERSHELL_PROCESSES:
        return False

    return bool(ENCODED_OPTION.search(command))
