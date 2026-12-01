#!/usr/bin/env python3

import argparse
import getpass
import hashlib
import ipaddress
import os
import re
import secrets
import tempfile
import warnings

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

SINCE_VARIABLES = (
    "SIEM_WINDOWS_SECURITY_SINCE",
    "SIEM_WINDOWS_SEQUENCE_SINCE",
    "SIEM_SSH_SEQUENCE_SINCE",
    "SIEM_POWERSHELL_SINCE",
    "SIEM_LINUX_AUDIT_SINCE",
    "SIEM_LINUX_SUDO_SINCE",
    "SIEM_NGINX_SECURITY_SINCE",
    "SIEM_DOCKER_SECURITY_SINCE",
)


def validate_options(instance, bind_ip, port, host, ui_at):
    if (
        not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", instance)
        or instance == "example"
    ):
        raise ValueError("Invalid instance name")

    try:
        ipaddress.IPv4Address(bind_ip)
    except ValueError:
        raise ValueError("Invalid IPv4 bind address") from None

    if not 1 <= port <= 65535:
        raise ValueError("Invalid HTTPS port")

    if (
        len(host) > 253
        or host == "localhost"
        or not re.search(r"[a-z]", host)
        or any(
            not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
                label,
            )
            for label in host.split(".")
        )
    ):
        raise ValueError("Invalid additional HTTPS hostname")

    if ui_at not in ("localhost", "host"):
        raise ValueError("Invalid UI address selection")


def hash_password(password):
    raw = password.encode("utf-8")

    if len(password) < 12:
        raise ValueError(
            "Operator password must contain at least 12 characters"
        )

    if len(raw) > 1024 or any(
        char in password for char in ("\x00", "\r", "\n")
    ):
        raise ValueError("Invalid operator password")

    salt = secrets.token_bytes(16)

    digest = hashlib.scrypt(
        raw,
        salt=salt,
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )

    return f"{salt.hex()}:{digest.hex()}"


def build_config(
    instance,
    bind_ip,
    port,
    host,
    password,
    ui_at="localhost",
):
    validate_options(
        instance, bind_ip, port, host, ui_at
    )

    ui_host = localhost = "localhost"

    if ui_at == "host":
        ui_host = host

    origin = f"https://{ui_host}"

    if port != 443:
        origin += f":{port}"

    config = {
        "COMPOSE_PROJECT_NAME": instance,
        "SIEM_CONTAINER_PREFIX": instance,
        "POSTGRES_DB": "siem",
        "POSTGRES_USER": "siem_app",
        "POSTGRES_PASSWORD": secrets.token_hex(32),
        "SIEM_ADMIN_TOKEN": secrets.token_hex(32),
        "SIEM_BIND_IP": bind_ip,
        "SIEM_HTTPS_PORT": str(port),
        "SIEM_HTTPS_HOST": host,
        "SIEM_UI_ORIGIN": origin,
        "SIEM_UI_PASSWORD_HASH": hash_password(password),
    }

    for variable in SINCE_VARIABLES:
        config[variable] = "1970-01-01T00:00:00Z"

    return config


def write_config(path, config):
    temporary = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=".env-tmp-",
            delete=False,
        ) as output:
            temporary = Path(output.name)

            os.fchmod(output.fileno(), 0o600)

            for key, value in config.items():
                output.write(f"{key}={value}\n")

            output.flush()
            os.fsync(output.fileno())

        # Создаём файл атомарно, без перезаписи.
        os.link(temporary, path)

    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(
        description="Generate private SIEM configuration"
    )

    parser.add_argument("--instance", required=True)
    parser.add_argument("--bind-ip", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9443)
    parser.add_argument("--host", default="siem.lab.test")

    parser.add_argument(
        "--ui-at",
        choices=("localhost", "host"),
        default="localhost",
    )

    args = parser.parse_args()
    host = args.host.lower()

    try:
        validate_options(
            args.instance,
            args.bind_ip,
            args.port,
            host,
            args.ui_at,
        )

        path = ROOT / f".env.{args.instance}"

        if path.exists() or path.is_symlink():
            raise ValueError(
                f"Configuration already exists: {path}"
            )

        with warnings.catch_warnings():
            warnings.simplefilter(
                "error", getpass.GetPassWarning
            )

            password = getpass.getpass(
                "Operator password: "
            )

            confirmation = getpass.getpass(
                "Confirm password: "
            )

        if password != confirmation:
            raise ValueError("Passwords do not match")

        config = build_config(
            args.instance,
            args.bind_ip,
            args.port,
            host,
            password,
            args.ui_at,
        )

        write_config(path, config)

    except (ValueError, OSError) as exc:
        parser.error(str(exc))

    except (
        getpass.GetPassWarning,
        EOFError,
        KeyboardInterrupt,
    ):
        parser.exit(
            1, "\nSecure password input cancelled\n"
        )

    print("Configuration created:", path)
    print("Instance:", args.instance)
    print("UI:", config["SIEM_UI_ORIGIN"])
    print("Secrets are stored in the private configuration file")


if __name__ == "__main__":
    main()
