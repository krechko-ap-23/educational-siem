#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
cd "$ROOT"

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

if [[ $# -ne 4 || "$1" != "--instance" ]]; then
    fail "Usage: $0 --instance NAME backup-db|restore-check PATH"
fi

INSTANCE="$2"
ACTION="$3"
TARGET="$4"

case "$ACTION" in
    backup-db|restore-check)
        ;;
    *)
        fail "Unsupported action"
        ;;
esac

"$ROOT/scripts/install.sh" \
    --instance "$INSTANCE" \
    --check >/dev/null

CONFIG="$ROOT/.env.$INSTANCE"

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

umask 077

case "$ACTION" in
    backup-db)

        destination="$(cd -- "$TARGET" && pwd -P)"

        if [[ "$destination" == "$ROOT" ||
              "$destination" == "$ROOT/"* ]]; then
            fail "Backup directory must be outside repository"
        fi

        partial=$(mktemp \
            "$destination/$INSTANCE-$(date -u +%Y%m%d_%H%M%S)-XXXXXXXX")

        trap 'rm -f -- "$partial"' EXIT

        dump="$partial.dump"

        dc exec -T db sh -ec '
            pg_dump \
                -U "$POSTGRES_USER" \
                -d "$POSTGRES_DB" \
                --format=custom
        ' > "$partial"

        toc=$(dc exec -T db \
            pg_restore --list < "$partial")

        for table in servers agents events alerts alert_status_history; do
            grep -Fq "TABLE DATA public $table " <<< "$toc" ||
                fail "Missing table in backup: $table"
        done

        ln -- "$partial" "$dump"
        rm -f -- "$partial"

        trap - EXIT

        echo "DATABASE BACKUP: SUCCESS"
        echo "Backup: $dump"

        sha256sum "$dump"
        ;;

    restore-check)

        dump="$(realpath -e -- "$TARGET")"

        [[ -f "$dump" && -r "$dump" ]] ||
            fail "Backup file is not readable"

        VERIFY="siem-restore-$(python3 -c \
            'import secrets; print(secrets.token_hex(8))')"

        verify() {
            docker compose \
                --env-file "$CONFIG" \
                -p "$VERIFY" \
                -f "$ROOT/docker-compose.verify.yml" \
                "$@"
        }

        # Не допускаем совпадения с существующим проектом.
        [[ -z "$(docker ps -aq \
            --filter "label=com.docker.compose.project=$VERIFY")" ]] ||
            fail "Restore project already exists"

        if docker volume inspect \
            "${VERIFY}_verify_postgres_data" \
            >/dev/null 2>&1; then
            fail "Restore volume already exists"
        fi

        if docker network inspect \
            "${VERIFY}_default" \
            >/dev/null 2>&1; then
            fail "Restore network already exists"
        fi

        cleanup() {
            verify down -v --remove-orphans
        }

        trap cleanup EXIT

        echo "===== ISOLATED RESTORE CHECK ====="
        echo "Verification project: $VERIFY"

        verify up -d \
            --wait \
            --wait-timeout 120 \
            --pull never db

        verify exec -T db \
            pg_restore --list \
            < "$dump" > /dev/null

        verify exec -T db sh -ec '
            pg_restore \
                -U "$POSTGRES_USER" \
                -d "$POSTGRES_DB" \
                --no-owner \
                --no-privileges \
                --exit-on-error \
                --single-transaction
        ' < "$dump"

        echo "===== RESTORED DATABASE ====="

        verify exec -T db sh -ec '
            psql -X -v ON_ERROR_STOP=1 \
                -U "$POSTGRES_USER" \
                -d "$POSTGRES_DB"
        ' <<'SQL'

SELECT version_num FROM alembic_version;

SELECT 'servers' AS table_name, COUNT(*) FROM servers
UNION ALL SELECT 'agents', COUNT(*) FROM agents
UNION ALL SELECT 'events', COUNT(*) FROM events
UNION ALL SELECT 'alerts', COUNT(*) FROM alerts
UNION ALL SELECT 'alert_status_history', COUNT(*)
FROM alert_status_history;

SELECT
    'events' AS table_name,
    md5(COALESCE(
        string_agg(id::text, ',' ORDER BY id),
        ''
    )) AS identity_checksum
FROM events
UNION ALL
SELECT
    'alerts',
    md5(COALESCE(
        string_agg(id::text, ',' ORDER BY id),
        ''
    ))
FROM alerts;

SQL

        echo "===== CLEANUP VERIFICATION PROJECT ====="

        cleanup
        trap - EXIT

        echo "DATABASE RESTORE CHECK: SUCCESS"
        ;;

esac
