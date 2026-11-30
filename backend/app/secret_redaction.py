import re


REDACTED = "[REDACTED]"

AGENT_TOKEN_PATTERN = re.compile(
    r"siem_agent_[A-Za-z0-9_-]{43}"
)

BEARER_PATTERN = re.compile(
    r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/\-]+=*"
)

SENSITIVE_KEYS = {
    "password",
    "passwd",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "client_secret",
    "authorization",
    "private_key",
}


def redact_text(value):
    value = AGENT_TOKEN_PATTERN.sub(REDACTED, value)

    value = BEARER_PATTERN.sub(
        lambda match: match.group(1) + REDACTED,
        value,
    )

    return value


def redact_secrets(value):
    if isinstance(value, str):
        return redact_text(value)

    if isinstance(value, dict):
        return {
            key: (
                REDACTED
                if key.lower() in SENSITIVE_KEYS
                else redact_secrets(item)
            )
            for key, item in value.items()
        }

    if isinstance(value, list):
        return [
            redact_secrets(item)
            for item in value
        ]

    return value
