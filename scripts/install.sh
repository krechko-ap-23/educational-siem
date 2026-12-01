#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"

cd "$ROOT"

usage() {
    echo "Usage:"
    echo "  $0 --instance NAME [--check]"
    exit 2
}

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

if [[ $# -lt 2 || $# -gt 3 || $1 != "--instance" ]]; then
    usage
fi

INSTANCE="$2"
MODE="${3:-}"

[[ -z "$MODE" || "$MODE" == "--check" ]] || usage

[[ "$INSTANCE" =~ ^[a-z][a-z0-9-]{0,47}$ ]] ||
    fail "Invalid instance name"

case "$INSTANCE" in
    siem|educational-siem|example)
        fail "Reserved instance name"
        ;;
esac

CONFIG="$ROOT/.env.$INSTANCE"

echo "===== SIEM INSTALLER ====="
echo "Instance: $INSTANCE"

echo "===== REQUIRED TOOLS ====="

for tool in docker python3 curl openssl; do
    command -v "$tool" >/dev/null ||
        fail "Required tool missing: $tool"
done

docker info >/dev/null
docker compose version

echo "===== CONFIGURATION SAFETY CHECK ====="

CONFIG_VALUES=$(python3 - "$CONFIG" "$INSTANCE" <<'PY'
import os
import re
import stat
import sys

from datetime import datetime
from pathlib import Path

from scripts.generate_config import (
    SINCE_VARIABLES,
    validate_options,
)

path = Path(sys.argv[1])
instance = sys.argv[2]


def fail(message):
    raise SystemExit(message)


if path.is_symlink() or not path.is_file():
    fail("Private configuration file not found")

metadata = path.stat()

if stat.S_IMODE(metadata.st_mode) != 0o600:
    fail("Configuration permissions must be 600")

if metadata.st_uid != os.getuid():
    fail("Invalid configuration owner")

config = {}

for line in path.read_text().splitlines():
    key, separator, value = line.partition("=")

    if not separator or key in config:
        fail("Invalid configuration format")

    config[key] = value

expected = {
    "COMPOSE_PROJECT_NAME",
    "SIEM_CONTAINER_PREFIX",
    "POSTGRES_DB",
    "POSTGRES_USER",
    "POSTGRES_PASSWORD",
    "SIEM_ADMIN_TOKEN",
    "SIEM_BIND_IP",
    "SIEM_HTTPS_PORT",
    "SIEM_HTTPS_HOST",
    "SIEM_UI_ORIGIN",
    "SIEM_UI_PASSWORD_HASH",
    *SINCE_VARIABLES,
}

if set(config) != expected:
    fail("Unexpected configuration variables")

if (
    config["COMPOSE_PROJECT_NAME"] != instance
    or config["SIEM_CONTAINER_PREFIX"] != instance
):
    fail("Instance name mismatch")

if (
    config["POSTGRES_DB"] != "siem"
    or config["POSTGRES_USER"] != "siem_app"
):
    fail("Invalid database configuration")

for key in ("POSTGRES_PASSWORD", "SIEM_ADMIN_TOKEN"):
    if not re.fullmatch(r"[a-f0-9]{64}", config[key]):
        fail(f"Invalid secret format: {key}")

if not re.fullmatch(
    r"[a-f0-9]{32}:[a-f0-9]{64}",
    config["SIEM_UI_PASSWORD_HASH"],
):
    fail("Invalid operator password hash")

bind_ip = config["SIEM_BIND_IP"]
port = int(config["SIEM_HTTPS_PORT"])
host = config["SIEM_HTTPS_HOST"]
origin = config["SIEM_UI_ORIGIN"]

validate_options(
    instance, bind_ip, port, host, "localhost"
)

if str(port) != config["SIEM_HTTPS_PORT"]:
    fail("Invalid port format")

suffix = "" if port == 443 else f":{port}"

if origin not in (
    f"https://localhost{suffix}",
    f"https://{host}{suffix}",
):
    fail("Invalid UI origin")

for key in SINCE_VARIABLES:
    value = config[key]

    if not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",
        value,
    ):
        fail(f"Invalid timestamp: {key}")

    datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

print(bind_ip, port, host, origin)
PY
)

read -r BIND_IP PORT HTTPS_HOST UI_ORIGIN <<< "$CONFIG_VALUES"

echo "Private configuration: OK"
echo "HTTPS origin: $UI_ORIGIN"

# Не допускаем подмены параметров установки
# переменными текущего окружения.
while IFS='=' read -r key unused; do
    unset "$key"
done < "$CONFIG"

unset COMPOSE_FILE COMPOSE_ENV_FILES

dc() {
    docker compose \
        --env-file "$CONFIG" \
        -p "$INSTANCE" \
        -f "$ROOT/docker-compose.yml" \
        "$@"
}

echo "===== COMPOSE CONFIGURATION ====="

dc config --quiet

echo "===== RESOURCE ISOLATION ====="

for service in db api correlator proxy; do
    name="$INSTANCE-$service"

    if owner=$(docker container inspect \
        --format '{{index .Config.Labels "com.docker.compose.project"}}' \
        "$name" 2>/dev/null); then

        [[ "$owner" == "$INSTANCE" ]] ||
            fail "Container belongs to another project: $name"
    fi
done

for volume in postgres_data caddy_data caddy_config; do
    name="${INSTANCE}_${volume}"

    if owner=$(docker volume inspect \
        --format '{{index .Labels "com.docker.compose.project"}}' \
        "$name" 2>/dev/null); then

        [[ "$owner" == "$INSTANCE" ]] ||
            fail "Volume belongs to another project: $name"
    fi
done

echo "Resource isolation: OK"

if [[ "$MODE" == "--check" ]]; then
    echo "SIEM INSTALLATION PREFLIGHT: SUCCESS"
    exit 0
fi

echo "===== BUILD SIEM IMAGES ====="

dc build api correlator

echo "===== START POSTGRESQL ====="

dc up -d --wait --wait-timeout 120 db

echo "===== APPLY DATABASE MIGRATIONS ====="

dc run --rm -T --no-deps \
    api alembic upgrade head

echo "===== START SIEM SERVICES ====="

dc up -d --no-build api proxy correlator

echo "===== EXPORT ROOT CA ====="

umask 077

CERT_DIR="$ROOT/.siem-local/instances/$INSTANCE"

mkdir -p "$CERT_DIR"
chmod 700 "$CERT_DIR"

CA="$CERT_DIR/root-ca.crt"

TEMP_CA=$(mktemp "$CERT_DIR/ca-XXXXXXXX")

trap 'rm -f -- "$TEMP_CA"' EXIT

CA_READY=0

for attempt in $(seq 1 30); do
    if dc exec -T proxy \
        cat /data/caddy/pki/authorities/local/root.crt \
        > "$TEMP_CA" 2>/dev/null &&
        openssl x509 -in "$TEMP_CA" -noout \
        >/dev/null 2>&1; then

        CA_READY=1
        break
    fi

    sleep 2
done

[[ "$CA_READY" -eq 1 ]] ||
    fail "Root CA not available"

[[ ! -L "$CA" ]] ||
    fail "Unexpected CA symlink"

if [[ -e "$CA" ]]; then
    cmp -s "$CA" "$TEMP_CA" ||
        fail "Existing CA differs; manual verification required"
else
    mv -- "$TEMP_CA" "$CA"
fi

echo "Root CA: $CA"

echo "===== HTTPS AND DATABASE CHECK ====="

CONNECT_IP="$BIND_IP"

if [[ "$CONNECT_IP" == "0.0.0.0" ]]; then
    CONNECT_IP="127.0.0.1"
fi

probe() {
    local host="$1"

    curl --noproxy '*' \
        --cacert "$CA" \
        --resolve "$host:$PORT:$CONNECT_IP" \
        --fail --silent --show-error \
        --max-time 5 \
        "https://$host:$PORT/health/db" |
    python3 -c '
import json
import sys

value = json.load(sys.stdin)

sys.exit(
    0 if value.get("status") == "ok"
    and value.get("database") == "connected"
    else 1
)
'
}

READY=0

for attempt in $(seq 1 30); do
    if probe localhost 2>/dev/null &&
        probe "$HTTPS_HOST" 2>/dev/null; then

        READY=1
        break
    fi

    sleep 2
done

[[ "$READY" -eq 1 ]] ||
    fail "HTTPS or database health check failed"

echo "HTTPS and PostgreSQL: OK"

dc ps

echo "===== INSTALLATION RESULT ====="
echo "SIEM INSTALLATION: SUCCESS"
echo "Instance: $INSTANCE"
echo "Operator origin: $UI_ORIGIN"
echo "Root CA: $CA"

