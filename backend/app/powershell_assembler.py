from dataclasses import dataclass

from app.powershell_normalizer import normalize_powershell_event
from app.secret_redaction import redact_secrets


MAX_FRAGMENTS = 1024
MAX_SCRIPT_LENGTH = 2_000_000


@dataclass(frozen=True)
class AssemblyResult:
    status: str
    script_block_id: str | None = None
    script_text: str | None = None
    script_path: str | None = None
    evidence_ids: tuple = ()
    expected: int = 0
    received: int = 0


def assemble_script_block(events):
    fragments = {}
    evidence = {}
    identity = None
    expected = None
    script_path = None
    length = 0

    for event in events:
        if event.source != "windows.powershell":
            return AssemblyResult("invalid")

        payload = normalize_powershell_event(
            event.payload
        )

        if payload.get("event_type") != "powershell_script_block":
            return AssemblyResult("invalid")

        if payload.get("synthetic") is not False:
            return AssemblyResult("invalid")

        if not payload.get("fragment_valid"):
            return AssemblyResult("invalid")

        block_id = payload.get("script_block_id")
        number = payload.get("fragment_number")
        total = payload.get("fragment_total")
        text = payload.get("script_block_text")
        path = payload.get("script_path")

        if (
            not block_id
            or not isinstance(text, str)
            or total > MAX_FRAGMENTS
        ):
            return AssemblyResult("invalid")

        current_identity = (
            str(event.agent_id),
            block_id,
        )

        if identity is None:
            identity = current_identity
            expected = total
            script_path = path

        elif (
            identity != current_identity
            or expected != total
            or script_path != path
        ):
            return AssemblyResult("conflict")

        if number in fragments:
            if fragments[number] != text:
                return AssemblyResult("conflict")

            continue

        length += len(text)

        if length > MAX_SCRIPT_LENGTH:
            return AssemblyResult("too_large")

        fragments[number] = text
        evidence[number] = str(event.id)

    if identity is None:
        return AssemblyResult("empty")

    if len(fragments) != expected:
        return AssemblyResult(
            status="incomplete",
            script_block_id=identity[1],
            expected=expected,
            received=len(fragments),
        )

    numbers = range(1, expected + 1)

    script_text = "".join(
        fragments[number]
        for number in numbers
    )

    script_text = redact_secrets(script_text)

    return AssemblyResult(
        status="complete",
        script_block_id=identity[1],
        script_text=script_text,
        script_path=script_path,
        evidence_ids=tuple(
            evidence[number]
            for number in numbers
        ),
        expected=expected,
        received=len(fragments),
    )
