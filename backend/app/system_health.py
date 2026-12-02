import json

from http.client import HTTPException as HTTPClientError
from urllib.parse import urlsplit
from urllib.request import (
    Request,
    build_opener,
    ProxyHandler,
    HTTPRedirectHandler,
)

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.ai.config import OLLAMA_URL, OLLAMA_MODEL
from app.system_settings import get_agent_recent_minutes


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def read_system_health(db):
    result = {
        "database_online": False,
        "database_version": None,
        "revision": None,
        "monitoring_minutes": None,
    }

    try:
        result["database_version"] = db.scalar(
            text("SHOW server_version")
        )

        result["database_online"] = True

        result["revision"] = db.scalar(
            text("SELECT version_num FROM alembic_version")
        )

        result["monitoring_minutes"] = (
            get_agent_recent_minutes(db)
        )

    except SQLAlchemyError:
        try:
            db.rollback()
        except SQLAlchemyError:
            pass

    return result


def probe_ollama():
    unavailable = {
        "state": "unavailable",
    }

    try:
        parts = urlsplit(OLLAMA_URL)

        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
        ):
            return unavailable

        opener = build_opener(
            ProxyHandler({}),
            NoRedirect(),
        )

        request = Request(
            OLLAMA_URL + "/api/tags",
            headers={"Accept": "application/json"},
            method="GET",
        )

        with opener.open(request, timeout=2) as response:
            raw = response.read(131073)

        if len(raw) > 131072:
            return unavailable

        payload = json.loads(raw)

        if not isinstance(payload, dict):
            return unavailable

        models = payload.get("models")

        if not isinstance(models, list):
            return unavailable

        configured = OLLAMA_MODEL

        if ":" not in configured.rsplit("/", 1)[-1]:
            configured += ":latest"

        names = {OLLAMA_MODEL, configured}

        installed = any(
            isinstance(item, dict)
            and (
                item.get("name") in names
                or item.get("model") in names
            )
            for item in models
        )

        return {
            "state": (
                "installed"
                if installed
                else "model_missing"
            ),
        }

    except (
        OSError,
        ValueError,
        TypeError,
        HTTPClientError,
    ):
        return unavailable
