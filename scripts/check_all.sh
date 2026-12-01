#!/usr/bin/env bash

set -euo pipefail
umask 077

cd "$(dirname "${BASH_SOURCE[0]}")/.."

ROOT="$PWD"
OFFLINE=0

if [[ $# -gt 1 ]]; then
    echo "Usage: $0 [--offline]"
    exit 2
fi

case "${1:-}" in
    "")
        ;;
    --offline)
        OFFLINE=1
        ;;
    *)
        echo "Usage: $0 [--offline]"
        exit 2
        ;;
esac

PROJECT="siem-verify-$(date +%s)-$$"

mkdir -p backups/test-results

LOG="$ROOT/backups/test-results/${PROJECT}.log"

exec > >(tee "$LOG") 2>&1

TEMP_DIR="$(mktemp -d)"
READY=0

COMPOSE=(
    docker compose
    --project-directory "$ROOT"
    -f "$ROOT/docker-compose.verify.yml"
    -p "$PROJECT"
)

cleanup() {
    local status=$?

    trap - EXIT

    if [[ "$READY" == "1" ]]; then
        echo "===== CLEANUP ====="

        if [[ "$OFFLINE" == "1" ]]; then
            "${COMPOSE[@]}" down \
                --volumes --remove-orphans || status=1
        else
            "${COMPOSE[@]}" down \
                --volumes --remove-orphans \
                --rmi local || status=1
        fi
    fi

    rm -rf -- "$TEMP_DIR"

    echo "===== FINAL RESULT ====="

    if [[ "$status" == "0" ]]; then
        echo "SIEM VERIFICATION: SUCCESS"
    else
        echo "SIEM VERIFICATION: FAILED"
    fi

    echo "Report: $LOG"

    exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "===== SIEM VERIFICATION ====="
echo "Project: $PROJECT"
echo "Started: $(date -Iseconds)"

echo "===== REQUIRED TOOLS ====="

command -v python3 >/dev/null
command -v docker >/dev/null

docker compose version

echo "===== MAIN COMPOSE CONFIGURATION ====="

docker compose -f docker-compose.yml config --quiet

echo "===== DEPLOYMENT VERIFICATION ====="
bash scripts/check_deployment.sh

echo "===== COLLECTOR TESTS ====="

python3 -m unittest discover \
    -s collectors/tests \
    -p 'test_*.py'

MOUNTS=(
    -v "$ROOT/backend/tests:/app/tests:ro"
)

if [[ "$OFFLINE" == "1" ]]; then
    echo "===== OFFLINE MODE ====="

    docker image inspect \
        educational-siem-api:latest \
        postgres:17-alpine \
        >/dev/null

    cat > "$TEMP_DIR/offline.yml" <<'YAML'
services:
  api:
    image: educational-siem-api:latest
    pull_policy: never
YAML

    COMPOSE+=(
        -f "$TEMP_DIR/offline.yml"
    )

    MOUNTS+=(
        -v "$ROOT/backend/app:/app/app:ro"
        -v "$ROOT/backend/migrations:/app/migrations:ro"
        -v "$ROOT/backend/alembic.ini:/app/alembic.ini:ro"
    )
fi

echo "===== VERIFY COMPOSE CONFIGURATION ====="

"${COMPOSE[@]}" config --quiet

READY=1

if [[ "$OFFLINE" == "0" ]]; then
    echo "===== BUILD VERIFICATION API ====="

    "${COMPOSE[@]}" build api
fi

echo "===== START ISOLATED DATABASE ====="

if [[ "$OFFLINE" == "1" ]]; then
    "${COMPOSE[@]}" up -d \
        --wait --no-build --pull never db
else
    "${COMPOSE[@]}" up -d \
        --wait --no-build db
fi

echo "===== CREATE TEST DATABASE ====="

"${COMPOSE[@]}" exec -T db sh -ec '
    createdb -U "$POSTGRES_USER" siem_windows_test
'

echo "===== BACKEND VERIFICATION ====="

"${COMPOSE[@]}" run \
    --rm -T --no-deps --pull never \
    "${MOUNTS[@]}" \
    -w /app \
    api sh -ec '
        export DATABASE_URL="${DATABASE_URL%/*}/siem_windows_test"
        export PYTHONPATH=/app

        echo "===== DATABASE SAFETY CHECK ====="

        python - <<PY
from sqlalchemy import text
from app.database import SessionLocal, engine

try:
    with SessionLocal() as db:
        name = db.scalar(
            text("SELECT current_database()")
        )

    if name != "siem_windows_test":
        raise SystemExit("Unsafe database")

    print("Test database:", name)
finally:
    engine.dispose()
PY

        echo "===== PYTHON DEPENDENCIES ====="

        python -m pip check

        echo "===== DATABASE MIGRATIONS ====="

        alembic upgrade head
        alembic current
        alembic check

        echo "===== ALL BACKEND TESTS ====="

        python -W always::ResourceWarning - <<PY
import unittest

from app.database import engine

try:
    suite = unittest.defaultTestLoader.discover(
        "/app/tests",
        pattern="test_*.py",
    )

    result = unittest.TextTestRunner(
        verbosity=1
    ).run(suite)

finally:
    engine.dispose()

if result.testsRun == 0:
    raise SystemExit("No backend tests executed")

raise SystemExit(
    0 if result.wasSuccessful() else 1
)
PY
    '

echo "===== ALL CHECKS COMPLETED ====="
