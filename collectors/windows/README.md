# SIEM LAB — Windows Collector

Коллектор событий Windows для учебной системы SIEM LAB.

## Возможности

- Security, System, Application, OpenSSH и PowerShell.
- Передача событий через HTTPS.
- Индивидуальная аутентификация агента.
- Сохранение позиции чтения журналов.
- Защита от параллельных запусков.
- Маскирование токенов в сообщениях.
- Автоматическая регистрация задачи планировщика.

## Требования

- Windows с Windows PowerShell 5.1.
- Доступ к выбранным журналам событий.
- Сетевой доступ к серверу SIEM LAB.
- Доверенный корневой сертификат экземпляра SIEM.

Не отключайте проверку TLS-сертификатов.
Для Security могут требоваться дополнительные права
чтения журнала. Проверяйте доступ до установки.

## Регистрация агента

На сервере SIEM используйте scripts/register_agent.py.
Утилита создаёт источник, агента и индивидуальный токен.

Файл токена необходимо передать на Windows
по защищённому каналу. Не помещайте его в Git.

## Предварительная проверка

Запустите Windows PowerShell:

    powershell.exe -NoProfile -ExecutionPolicy RemoteSigned

В каталоге коллектора:

    .\install.ps1 -Instance workstation -IngestUrl "https://siem.example.test:9443/ingest/events" -TokenFile "C:\private\agent-token.json" -Channels @("System","Application") -Check

## Установка

    .\install.ps1 -Instance workstation -IngestUrl "https://siem.example.test:9443/ingest/events" -TokenFile "C:\private\agent-token.json" -Channels @("System","Application") -Install

Введите пароль текущей учётной записи Windows
при создании задачи планировщика.

Задача регистрируется в отключённом состоянии.
После проверки конфигурации включите её:

    Enable-ScheduledTask -TaskName "EducationalSIEM-WindowsCollector-workstation"
    Start-ScheduledTask -TaskName "EducationalSIEM-WindowsCollector-workstation"

При первой установке старая история не пересылается.
Повторная установка с прежней конфигурацией сохраняет
существующие курсоры и задачу планировщика.

Изменение параметров или обновление исходного кода
существующего экземпляра пока требует отдельной процедуры.

## Хранение данных

Каталог экземпляра:

    %LOCALAPPDATA%\EducationalSIEM-workstation

Содержимое:

- collector.ps1 — код коллектора;
- config.json — параметры подключения;
- agent-token.json — индивидуальные учётные данные;
- cursor.xml — позиции чтения;
- collector-YYYYMMDD.log — журналы работы.

## Удаление

    .\uninstall.ps1 -Instance workstation

Удаляется задача конкретного экземпляра.
Конфигурация и курсоры сохраняются.
Системные журналы Windows не изменяются.

Для прекращения доступа к SIEM деактивируйте агента
через административный API.

## Проверка

    .\tests\test_config.ps1
    .\tests\test_install.ps1

Автоматические тесты не используют реальные токены
и не отправляют события на действующий сервер SIEM.

## Результаты испытаний

01.12.2026 выполнено сквозное испытание на WINDOWS01.

- Контрольное событие Application: Event ID 100.
- Record ID: 1188.
- Передача события через HTTPS и запись в PostgreSQL подтверждены.
- Разница временных отметок: 6,19 секунды.
- Повторная установка сохранила файлы и курсоры.
- Тестовые задачи удалены, тестовый агент деактивирован.

Новый установщик проверен на журнале Application.
Сбор остальных поддерживаемых журналов проверялся
ранее действующим Windows-коллектором.
