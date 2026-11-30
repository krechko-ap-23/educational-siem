#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")/.."

PORT="${SIEM_HTTPS_PORT:-9443}"
HOST="${SIEM_HTTPS_HOST:-siem.lab.test}"
CA_CERT="${SIEM_CA_CERT:-certs/siem-lab-root.crt}"

probe() {
    for host in localhost "$HOST"; do
        curl --noproxy '*' \
            --cacert "$CA_CERT" \
            --resolve "$host:$PORT:127.0.0.1" \
            --fail --silent --show-error \
            --max-time 5 \
            -o /dev/null \
            "https://$host:$PORT/health" || return $?
    done
}

wait_https() {
    local rc=1

    for attempt in {1..5}; do
        if probe; then
            return 0
        else
            rc=$?
        fi

        sleep 2
    done

    return "$rc"
}

if wait_https; then
    echo "HTTPS: OK"
else
    rc=$?

    if [ "$rc" -eq 60 ]; then
        echo "TLS verification failed. Restarting Caddy once..."
        docker compose restart proxy

        sleep 5

        wait_https || {
            echo "HTTPS recovery failed. Check Caddy logs."
            exit 1
        }
    else
        echo "HTTPS unavailable. Check service status."
        exit "$rc"
    fi
fi

echo "HTTPS verification: SUCCESS"
