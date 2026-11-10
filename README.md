# Educational SIEM

Учебная SIEM на FastAPI, PostgreSQL 17, SQLAlchemy 2, Alembic и Caddy.

Реализованы серверы, агенты, события, приём journald и оповещения.

## Требования

WSL2 Ubuntu, Docker Compose и Python 3. Команды выполняются из корня проекта.

## Настройка новой установки

Скопируйте `.env.example` в `.env`, если `.env` ещё не существует. Заполните `POSTGRES_PASSWORD` и `SIEM_ADMIN_TOKEN`.

Для каждого секрета отдельно выполните:

```bash
python3 -c 'import secrets; print(secrets.token_hex(32))'
```

Существующий `.env` не перезаписывайте. Изменение пароля в `.env` не меняет пароль уже созданной БД.

## Первый запуск

```bash
docker compose config --quiet
docker compose build api
docker compose up -d db
docker compose ps
```

Дождитесь состояния `healthy` у БД. Затем:

```bash
docker compose run --rm --no-deps api alembic upgrade head
docker compose up -d api
docker compose up -d proxy
```

При ошибке остановитесь и выясните причину перед следующей командой.

## Локальный сертификат

На новой установке после запуска прокси скопируйте публичный сертификат CA:

```bash
mkdir -p certs
docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt certs/siem-lab-root.crt
```

Приватные ключи не копируйте и не публикуйте. Доверие браузера Windows к локальному CA настраивается отдельно.

## Проверка

```bash
curl --fail --show-error --silent --cacert certs/siem-lab-root.crt https://localhost:9443/health/db
python3 scripts/check_crud.py
```

Тест запросит значение `SIEM_ADMIN_TOKEN` со скрытым вводом. Он создаёт временные записи, проверяет операции и ограничения, затем удаляет созданные им записи.

Документация API: https://localhost:9443/docs

Защищённые маршруты используют Bearer-токен администратора.

## Повторный запуск

```bash
docker compose up -d db api
docker compose up -d proxy
```

У прокси отключён автоматический перезапуск.

## Хранение и зависимости

- `backend/requirements.txt` описывает прямые зависимости.
- `backend/requirements.lock.txt` фиксирует версии Python-пакетов для сборки.
- Базовые Docker-образы пока не закреплены по digest.
- Схема БД обновляется через Alembic. SQL-файлы из `database/migrations` не применяются дополнительно без отдельной проверки.
- Данные БД и CA хранятся в Docker volumes.
- Не используйте `docker compose down -v` для обычной остановки: эта команда удаляет volumes.
- `.env`, `certs/`, `backups/` и `.siem-local/` не публикуются в Git.
