#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"

cd "$ROOT"

usage() {
    echo "Usage:"
    echo "  $0 --instance NAME status"
    echo "  $0 --instance NAME start"
    echo "  $0 --instance NAME stop"
    echo "  $0 --instance NAME restart"
    echo "  $0 --instance NAME health"
    echo "  $0 --instance NAME logs [SERVICE]"
    echo "  $0 --instance NAME backup-db DIRECTORY"
    echo "  $0 --instance NAME restore-check DUMP_FILE"
    exit 2
}

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

if [[ $# -lt 3 || $# -gt 4 || $1 != "--instance" ]]; then
    usage
fi

INSTANCE="$2"
ACTION="$3"
SERVICE="${4:-}"

case "$ACTION" in
    status|start|stop|restart|health|logs|backup-db|restore-check)
        ;;
    *)
        usage
        ;;
esac

case "$ACTION" in
    backup-db|restore-check)
        [[ -n "$SERVICE" ]] || usage

        exec "$ROOT/scripts/instance_backup.sh" \
            --instance "$INSTANCE" "$ACTION" "$SERVICE"
        ;;
esac

if [[ "$ACTION" != "logs" && -n "$SERVICE" ]]; then
    usage
fi

case "$SERVICE" in
    ""|db|api|correlator|proxy)
        ;;
    *)
        fail "Unknown service"
        ;;
esac

# Повторно используем проверки безопасности установщика.
"$ROOT/scripts/install.sh" \
    --instance "$INSTANCE" \
    --check >/dev/null

CONFIG="$ROOT/.env.$INSTANCE"

CA="$ROOT/.siem-local/instances/$INSTANCE/root-ca.crt"

config_value() {
    sed -n "s/^$1=//p" "$CONFIG"
}

BIND_IP="$(config_value SIEM_BIND_IP)"
PORT="$(config_value SIEM_HTTPS_PORT)"
HTTPS_HOST="$(config_value SIEM_HTTPS_HOST)"
UI_ORIGIN="$(config_value SIEM_UI_ORIGIN)"

# Не используем случайно экспортированные параметры
# другого экземпляра SIEM.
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

require_installed() {
    for service in db api correlator proxy; do
        docker container inspect \
            "$INSTANCE-$service" \
            >/dev/null 2>&1 ||
            fail "Instance is not fully installed"
    done
}

check_health() {
    for service in db api correlator proxy; do
        state=$(docker inspect \
            --format '{{.State.Status}}' \
            "$INSTANCE-$service") || return 1

        if [[ "$state" != "running" ]]; then
            echo "$service: $state" >&2
            return 1
        fi
    done

    state=$(docker inspect \
        --format '{{.State.Health.Status}}' \
        "$INSTANCE-db") || return 1

    [[ "$state" == "healthy" ]] || return 1

    [[ -f "$CA" && ! -L "$CA" ]] ||
        return 1

    local connect_ip="$BIND_IP"

    if [[ "$connect_ip" == "0.0.0.0" ]]; then
        connect_ip="127.0.0.1"
    fi

    for host in localhost "$HTTPS_HOST"; do
        curl --noproxy '*' \
            --cacert "$CA" \
            --resolve "$host:$PORT:$connect_ip" \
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
' || return 1

        echo "HTTPS $host:$PORT: OK"
    done

    echo "PostgreSQL: OK"
    echo "All four containers: running"
    echo "SIEM HEALTH: SUCCESS"
}

start_instance() {
    require_installed

    dc start db

    local db_ready=0

    for attempt in $(seq 1 30); do
        if [[ "$(docker inspect \
            --format '{{.State.Health.Status}}' \
            "$INSTANCE-db")" == "healthy" ]]; then

            db_ready=1
            break
        fi

        sleep 2
    done

    [[ "$db_ready" -eq 1 ]] ||
        fail "PostgreSQL readiness timeout"

    dc start api correlator proxy

    for attempt in $(seq 1 30); do
        if check_health 2>/dev/null; then
            return 0
        fi

        sleep 2
    done

    fail "SIEM readiness timeout"
}

echo "Instance: $INSTANCE"
echo "UI: $UI_ORIGIN"

case "$ACTION" in
    status)
        dc ps -a
        ;;

    start)
        start_instance
        ;;

    stop)
        require_installed

        dc stop

        echo "SIEM STOPPED"
        echo "Persistent data preserved"
        ;;

    restart)
        require_installed

        dc stop

        start_instance
        ;;

    health)
        require_installed

        check_health ||
            fail "SIEM health check failed"
        ;;

    logs)
        require_installed

        if [[ -n "$SERVICE" ]]; then
            dc logs --tail=80 "$SERVICE"
        else
            dc logs --tail=80
        fi
        ;;
esac
