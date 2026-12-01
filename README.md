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

## Поиск событий

`GET /events` поддерживает следующие параметры:

| Параметр | Назначение |
|---|---|
| `server_id` | UUID сервера |
| `agent_id` | UUID агента |
| `severity` | debug, info, warning, error или critical |
| `source` | Точное совпадение источника |
| `occurred_from` | Начало периода по времени события, включительно |
| `occurred_to` | Конец периода по времени события, включительно |
| `limit` | Размер страницы: от 1 до 200, по умолчанию 50 |
| `offset` | Число пропускаемых записей, по умолчанию 0 |

Все переданные фильтры применяются одновременно. Время передаётся в ISO 8601 с часовым поясом, например `2026-11-10T12:00:00Z`.

События сортируются по времени события от новых к старым, затем по ID по убыванию.

## Поиск оповещений

`GET /alerts` поддерживает параметры:

| Параметр | Назначение |
|---|---|
| `server_id` | UUID сервера |
| `rule_id` | Точный идентификатор правила |
| `src_ip` | IP источника |
| `synthetic` | true — учебные, false — остальные оповещения |
| `created_from` | Начало периода создания оповещения, включительно |
| `created_to` | Конец периода создания оповещения, включительно |
| `limit` | Размер страницы: от 1 до 200, по умолчанию 50 |
| `offset` | Число пропускаемых записей, по умолчанию 0 |

Все переданные фильтры применяются одновременно. Границы времени требуют часового пояса. Оповещения сортируются по времени создания от новых к старым, затем по ID по убыванию.

Некорректные параметры и обратный диапазон времени возвращают HTTP 422.

## Приём событий и корреляция

Агент отправляет события на `POST /ingest/events` со своим Bearer-токеном. Токен администратора используется отдельно для управления и чтения данных.

Для `linux.journald` обязателен `payload.journal_cursor`: непустая ASCII-строка длиной до 512 символов.

- Новое событие возвращает HTTP 201.
- Точный повтор курсора и данных для того же агента возвращает HTTP 200 с прежним ID.
- Повтор курсора с другими данными возвращает HTTP 409.

Учебное правило `ssh_failed_login_v1` обнаруживает не менее пяти неудачных входов SSH за 120 секунд с одного IP на одном сервере. Обрабатываются только события с `synthetic=true`.

Ручной запуск правила для выбранного сервера:

```bash
docker compose run --rm --no-deps api python -m app.correlate --training --server-id UUID_СЕРВЕРА
```

Замените `UUID_СЕРВЕРА` настоящим UUID. Без `--server-id` правило обрабатывает все подходящие учебные события. Для периодического запуска предусмотрены пользовательские таймеры systemd, описанные ниже.

## Дополнительные проверки

Проверки через HTTPS запускаются отдельно:

```bash
python3 scripts/check_crud.py
python3 scripts/check_ingest.py
python3 scripts/check_event_filters.py
python3 scripts/check_alert_flow.py
```

Каждый скрипт запрашивает токен администратора со скрытым вводом и удаляет созданные им временные данные после проверки. При ошибке очистки требуется проверить указанные тестовые записи.

`check_alert_flow.py` также использует Docker Compose для запуска корреляции и доступа к БД. Корреляция ограничивается временным сервером; его тестовые оповещения удаляются напрямую через БД.

Тесты правила корреляции:

```bash
docker compose run --rm --no-deps \
  -v "$PWD/backend/tests:/app/tests:ro" \
  api python -m unittest discover \
  -s tests -p 'test_correlation.py' -v
```

Для этих проверок БД должна работать, а миграции должны быть применены. Перед проверкой изменений приложения пересоберите образ API.


## Проверка миграций в отдельной БД

`docker-compose.verify.yml` запускает отдельную PostgreSQL без опубликованных портов и без прокси. Пароль в этом файле предназначен только для временной проверки.

В одном терминале задайте уникальное имя проекта:

```bash
VERIFY_PROJECT="siem-fresh-$(date +%Y%m%d%H%M%S)"
```

Соберите API и запустите проверочную БД:

```bash
docker compose -p "$VERIFY_PROJECT" -f docker-compose.verify.yml build api
docker compose -p "$VERIFY_PROJECT" -f docker-compose.verify.yml up -d --wait db
```

Перед миграциями убедитесь, что таблиц нет:

```bash
docker compose -p "$VERIFY_PROJECT" -f docker-compose.verify.yml exec -T db \
  psql -U siem_verify -d siem_verify \
  -c "SELECT tablename FROM pg_tables WHERE schemaname = 'public';"
```

Ожидается `(0 rows)`. Затем примените и проверьте миграции:

```bash
docker compose -p "$VERIFY_PROJECT" -f docker-compose.verify.yml run --rm api alembic upgrade head
docker compose -p "$VERIFY_PROJECT" -f docker-compose.verify.yml run --rm api alembic current
docker compose -p "$VERIFY_PROJECT" -f docker-compose.verify.yml run --rm api alembic check
```

Запустите тесты корреляции:

```bash
docker compose -p "$VERIFY_PROJECT" -f docker-compose.verify.yml run --rm \
  -v "$PWD/backend/tests:/app/tests:ro" \
  api python -m unittest discover \
  -s tests -p 'test_correlation.py' -v
```

После проверки остановите БД:

```bash
docker compose -p "$VERIFY_PROJECT" -f docker-compose.verify.yml stop db
```

Остановка сохраняет проверочный volume. Каждый новый уникальный проект создаёт отдельный volume. Рабочий проект и CA Caddy эта проверка не изменяет.

При ошибке любой команды остановитесь и выясните причину.

Для периодического запуска предусмотрены пользовательские таймеры systemd, описанные ниже.
## Периодический запуск в WSL Ubuntu

В `deploy/systemd/user/` находятся пользовательские сервисы и таймеры systemd:

- `educational-siem-journald.timer`: первый запуск сборщика через 10 секунд после активации, следующие — через 30 секунд после завершения предыдущего запуска.
- `educational-siem-correlation.timer`: первый запуск корреляции через 15 секунд, следующие — через 60 секунд после завершения предыдущего запуска.

Корреляция запускается с `--training` и обрабатывает только подходящие учебные события с `synthetic=true`.

Таймеры не запускают Docker, контейнеры или прокси. Для успешной работы нужны запущенные компоненты SIEM. Сборщик также требует локальную конфигурацию агента, курсор и сертификат CA.

### Установка на новой машине

Команды рассчитаны на проект в `~/educational-siem` и работающий пользовательский systemd:

```bash
mkdir -p ~/.config/systemd/user
cp deploy/systemd/user/educational-siem-* ~/.config/systemd/user/
systemctl --user daemon-reload
```

После настройки и проверки сборщика таймеры можно включить:

```bash
systemctl --user enable --now \
  educational-siem-journald.timer \
  educational-siem-correlation.timer
```

Это включает таймеры при старте пользовательского systemd. Само по себе это не обеспечивает запуск WSL при включении Windows.

### Проверка состояния

```bash
systemctl --user list-timers --all --no-pager \
  educational-siem-journald.timer \
  educational-siem-correlation.timer

systemctl --user show \
  educational-siem-journald.service \
  educational-siem-correlation.service \
  -p Id -p Result -p ExecMainStatus
```

### Остановка расписания

```bash
systemctl --user disable --now \
  educational-siem-journald.timer \
  educational-siem-correlation.timer
```

Отключение таймеров предотвращает следующие запуски, но не прерывает уже выполняющийся сервис.

Прокси запускается вручную:

```bash
docker compose up -d proxy
```


## Сценарий демонстрации SOC на защите

**Подготовка.** Убедитесь, что локальный SOC открывается по HTTPS и что в списке есть закрытый Windows-инцидент со связанными событиями 4625 и новое учебное оповещение для демонстрации смены статуса. В карточке учебного оповещения указано «Учебное событие — Да». Если учебное оповещение уже в работе, можно начать с заполнения заметки.

1. Откройте [главную SOC](https://localhost:9443/ui) и войдите как оператор. Покажите показатели за последние 24 часа и счётчики по текущим статусам за всё время.
2. Нажмите **«Закрытые»** и откройте инцидент `windows_failed_login_v1`. Покажите пять связанных событий **Windows Security Event 4625**. Раскройте «Показать исходный JSON» у одного из них и сопоставьте пользователя и IP-адрес с полями карточки события.
3. Нажмите **«Вернуться к оповещениям»** и покажите, что фильтр «Закрытые» сохранился. Выберите **«Новые»**, откройте подготовленное учебное оповещение и нажмите **«Взять в работу»**. В истории появится переход **«Новое → В работе»** с меткой оператора `operator`.
4. Введите заметку «Учебное оповещение проверено. Демонстрация завершена.» и нажмите **«Закрыть инцидент»**. Обновите карточку. Статус **«Закрыто»**, запись **«В работе → Закрыто»** и заметка останутся видны.

**Результат.** Правило корреляции связывает оповещение с исходными событиями. Оператор меняет статус через веб-интерфейс, а PostgreSQL сохраняет историю переходов с временем, меткой оператора и заметкой о закрытии.

## Переносимое развёртывание SIEM LAB

Инструкция по генерации конфигурации, установке,
управлению экземплярами и резервному копированию:

[Документация переносимой установки](docs/portable-installation.md)

## Установка сборщиков событий

- [Linux-агенты](collectors/README.md)
- [Windows-агент](collectors/windows/README.md)
