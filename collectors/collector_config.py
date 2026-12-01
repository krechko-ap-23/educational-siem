import os

from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler


def configured_path(name, default):
    value = os.environ.get(name)

    if value is None:
        return Path(default)

    if (
        not value
        or "\x00" in value
        or not Path(value).is_absolute()
    ):
        raise ValueError(
            f"{name} must contain an absolute path"
        )

    return Path(value)


def validate_ingest_url(value):
    if not isinstance(value, str) or any(
        char.isspace() or ord(char) < 32 or ord(char) == 127
        for char in value
    ):
        raise ValueError("Invalid HTTPS ingest URL")

    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise ValueError("Invalid HTTPS ingest URL") from None

    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.path != "/ingest/events"
        or parts.query
        or parts.fragment
        or port == 0
    ):
        raise ValueError("Invalid HTTPS ingest URL")

    return value


def ingest_url(default):
    return validate_ingest_url(
        os.environ.get("SIEM_INGEST_URL", default)
    )


def state_dir(default):
    return configured_path("SIEM_STATE_DIR", default)


def agent_config_path(default):
    return configured_path("SIEM_AGENT_CONFIG", default)


def ca_path(default):
    return configured_path("SIEM_CA_FILE", default)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(
        self, req, fp, code, msg, headers, newurl
    ):
        return None


def read_agent_credentials(legacy_token_file, config_file=None):
    import json
    import re
    from uuid import UUID

    if (
        config_file is None
        and "SIEM_AGENT_CONFIG" in os.environ
    ):
        config_file = agent_config_path(legacy_token_file)

    if config_file is None:
        token = Path(legacy_token_file).read_text(
            encoding="utf-8"
        ).strip()

        if not token:
            raise ValueError("Missing agent token")

        return token, None

    try:
        data = json.loads(
            Path(config_file).read_text(encoding="utf-8")
        )

        token = data["token"]
        agent_id = UUID(data["agent_id"])

        if (
            not isinstance(token, str)
            or not re.fullmatch(
                r"siem_agent_[A-Za-z0-9_-]{43}", token
            )
            or agent_id.int == 0
        ):
            raise ValueError

    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        raise ValueError(
            "Invalid agent configuration"
        ) from None

    return token, str(agent_id)
