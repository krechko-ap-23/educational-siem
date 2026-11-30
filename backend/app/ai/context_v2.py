import re
from uuid import UUID

from app.ai.context import build_context
from app.models import Event


ENCODED_FLAG = re.compile(
    r'(?:^|\s)-encodedcommand(?=\s|$)',
    re.IGNORECASE,
)


def build_context_v2(db, alert_id):
    context = build_context(db, alert_id)

    for evidence in context["evidence"]:
        fields = evidence["fields"]

        if (
            evidence["source"] != "windows.security"
            or fields.get("event_id") != 4688
        ):
            continue

        process = str(
            fields.get("process_name", "")
        ).replace("\\", "/").split("/")[-1].lower()

        if process not in (
            "powershell.exe",
            "pwsh.exe",
        ):
            continue

        event = db.get(
            Event,
            UUID(evidence["event_uuid"]),
        )

        if event is None:
            continue

        command = (event.payload or {}).get(
            "command_line"
        )

        if isinstance(command, str) and command.strip():
            fields["encoded_command_present"] = bool(
                ENCODED_FLAG.search(command)
            )

    return context
