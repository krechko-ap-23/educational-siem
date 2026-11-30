from uuid import UUID


NORMALIZER_VERSION = 1

PROVIDER = "Microsoft-Windows-PowerShell"
CHANNEL = "Microsoft-Windows-PowerShell/Operational"

EVENT_TYPES = {
    4103: "powershell_module_logging",
    4104: "powershell_script_block",
}

DERIVED_FIELDS = (
    "event_type",
    "normalizer_version",
    "script_block_id",
    "script_block_text",
    "script_path",
    "fragment_number",
    "fragment_total",
    "fragment_valid",
    "is_fragmented",
    "context_info",
    "module_payload",
)


def integer(value):
    if isinstance(value, bool):
        return None

    if not isinstance(value, (int, str)):
        return None

    try:
        return int(value)
    except (ValueError, TypeError):
        return None


def text(value):
    if isinstance(value, str) and value.strip():
        return value

    return None


def normalize_powershell_event(payload):
    result = dict(payload)

    for field in DERIVED_FIELDS:
        result.pop(field, None)

    event_id = integer(payload.get("event_id"))

    if payload.get("provider") != PROVIDER:
        return result

    if payload.get("log_name") != CHANNEL:
        return result

    if event_id not in EVENT_TYPES:
        return result

    data = payload.get("event_data")

    if not isinstance(data, dict):
        return result

    result["event_id"] = event_id
    result["event_type"] = EVENT_TYPES[event_id]
    result["os"] = "windows"
    result["service"] = "powershell"
    result["normalizer_version"] = NORMALIZER_VERSION
    result.setdefault("synthetic", False)

    def copy(key, raw_key):
        value = text(data.get(raw_key))

        if value is not None:
            result[key] = value

    if event_id == 4104:
        copy("script_block_text", "ScriptBlockText")
        copy("script_path", "Path")

        block_id = text(data.get("ScriptBlockId"))

        if block_id is not None:
            try:
                result["script_block_id"] = str(UUID(block_id))
            except ValueError:
                pass

        number = integer(data.get("MessageNumber"))
        total = integer(data.get("MessageTotal"))

        valid = (
            number is not None
            and total is not None
            and 1 <= number <= total
        )

        result["fragment_valid"] = valid

        if valid:
            result["fragment_number"] = number
            result["fragment_total"] = total
            result["is_fragmented"] = total > 1

    elif event_id == 4103:
        copy("context_info", "ContextInfo")
        copy("module_payload", "Payload")

    return result
