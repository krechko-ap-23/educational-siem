#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

echo "=== Конфигурация ==="
docker compose config --quiet

echo "=== Зависимости API ==="
docker compose exec -T api python -m pip check

echo "=== Миграции ==="
docker compose exec -T api alembic current
docker compose exec -T api alembic heads
docker compose exec -T api alembic check

echo "=== Тесты сборщика ==="
python3 -m unittest discover \
  -s collectors/tests -p 'test_journald_once.py' -v

echo "=== Тесты нормализации Windows ==="
PYTHONPATH=backend python3 -m unittest discover \
  -s backend/tests -p test_windows_normalizer.py -v

echo "=== Тесты корреляции ==="
docker compose run --rm --no-deps \
  -v "$PWD/backend/tests:/app/tests:ro" \
  api python -m unittest discover \
  -s tests -p 'test_correlation.py' -v

echo "=== Тесты реальной SSH-корреляции ==="
docker compose exec -T correlator sh -ec '
    export DATABASE_URL="${DATABASE_URL%/*}/siem_windows_test"
    python -
' < backend/tests/test_ssh_real_correlation.py

echo "=== Тесты сигнатурных правил Windows ==="
docker compose run --rm --no-deps -T \
  -v "$PWD/backend/app:/app/app:ro" \
  -v "$PWD/backend/tests:/app/tests:ro" \
  api python -m unittest discover \
  -s tests -p test_windows_signatures.py -v

echo "=== Интеграционные тесты сигнатур Windows ==="
docker compose run --rm --no-deps -T \
  -v "$PWD/backend/app:/app/app:ro" \
  -v "$PWD/backend/tests:/app/tests:ro" \
  api sh -ec '
    export DATABASE_URL="${DATABASE_URL%/*}/siem_windows_test"
    python -m unittest discover -s tests -p test_windows_signatures_db.py -v
  '

echo "=== Тесты корреляции последовательностей Windows ==="
docker compose run --rm --no-deps -T \
  -v "$PWD/backend/app:/app/app:ro" \
  -v "$PWD/backend/tests:/app/tests:ro" \
  api sh -ec '
    export DATABASE_URL="${DATABASE_URL%/*}/siem_windows_test"
    python -m unittest discover -s tests -p test_windows_sequences.py -v
  '

echo "=== Тесты нормализации OpenSSH ==="
PYTHONPATH=backend python3 -m unittest discover \
  -s backend/tests -p test_openssh_normalizer.py -v

echo "=== Тесты последовательностей SSH ==="
docker compose run --rm --no-deps -T \
  -v "$PWD/backend/app:/app/app:ro" \
  -v "$PWD/backend/tests:/app/tests:ro" \
  api sh -ec '
    export DATABASE_URL="${DATABASE_URL%/*}/siem_windows_test"
    python -m unittest discover -s tests -p test_ssh_sequences.py -v
  '

echo "=== Secret Redaction ==="
PYTHONPATH=backend python3 -m unittest discover \
    -s backend/tests -p test_secret_redaction.py -v

echo "=== HTTPS: CRUD ==="
python3 scripts/check_crud.py

echo "=== HTTPS: приём и токены агентов ==="
python3 scripts/check_ingest.py

echo "=== HTTPS: фильтры событий ==="
python3 scripts/check_event_filters.py

echo "=== HTTPS: корреляция и оповещения ==="
python3 scripts/check_alert_flow.py

echo "SUCCESS: все проверки пройдены."
