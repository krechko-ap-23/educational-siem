#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf '%s\n' \
        'Использование из репозитория educational-siem:' \
        '  bash scripts/siem_backup.sh backup /папка/для/копий' \
        '  bash scripts/siem_backup.sh restore-check /путь/к/копии.dump' >&2
    exit 2
}

[[ $# == 2 ]] || usage
action=$1
path=$2
root=$(git rev-parse --show-toplevel)

verify() {
    docker compose -p siem-overview-test -f docker-compose.verify.yml "$@"
}

case $action in
    backup)
        destination=$(cd -- "$path" && pwd -P)
        root=$(cd -- "$root" && pwd -P)
        if [[ $destination == "$root" || $destination == "$root/"* ]]; then
            printf '%s\n' 'Выберите папку для копий вне репозитория.' >&2
            exit 2
        fi

        cd -- "$root"
        umask 077
        partial=$(mktemp "$destination/siem-$(date -u +%Y%m%d_%H%M%S)-XXXXXXXX")
        trap 'rm -f -- "$partial"' EXIT
        dump="$partial.dump"

        docker compose exec -T db sh -ec \
            'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom' \
            > "$partial"
        toc=$(docker compose exec -T db pg_restore --list < "$partial")
        for table in events alerts alert_status_history; do
            if ! grep -Fq "TABLE DATA public $table " <<< "$toc"; then
                printf 'В архиве не найдена таблица public.%s\n' "$table" >&2
                exit 1
            fi
        done

        mv -T -- "$partial" "$dump"
        trap - EXIT
        printf 'Копия создана: %s\n' "$dump"
        ;;

    restore-check)
        dump=$(realpath -e -- "$path")
        [[ -f $dump && -r $dump ]] || usage
        cd -- "$root"
        restore_db="siem_restore_$(date -u +%Y%m%d_%H%M%S)_$RANDOM"

        verify up -d --wait db
        verify exec -T db pg_restore --list < "$dump" > /dev/null
        verify exec -T db sh -ec 'createdb -U "$POSTGRES_USER" "$1"' sh "$restore_db"
        printf 'Тестовая база: %s\n' "$restore_db"
        verify exec -T db sh -ec '
            pg_restore -U "$POSTGRES_USER" -d "$1" \
                --no-owner --no-privileges --exit-on-error --single-transaction
        ' sh "$restore_db" < "$dump"

        verify exec -T db sh -ec '
            psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$1"
        ' sh "$restore_db" <<'SQL'
SELECT version_num FROM public.alembic_version;
SELECT 'events' AS table_name, count(*) FROM public.events
UNION ALL SELECT 'alerts', count(*) FROM public.alerts
UNION ALL SELECT 'alert_status_history', count(*) FROM public.alert_status_history
UNION ALL SELECT 'closure_notes', count(*) FROM public.alert_status_history
    WHERE closure_note IS NOT NULL;
SQL
        ;;

    *) usage ;;
esac
