from dataclasses import dataclass

from app.mitre_catalog import (
    get_attack_mappings,
    get_unmapped_reason,
)



@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    source: str
    description: str
    severity: str
    method: str
    event_id: int | None = None
    event_type: str | None = None
    group_sid: str | None = None

    @property
    def attack_mappings(self):
        return get_attack_mappings(self.id)

    @property
    def attack_unmapped_reason(self):
        return get_unmapped_reason(self.id)


EXISTING_RULES = (
    Rule(
        "ssh_failed_login_v1",
        "Учебные неуспешные входы SSH",
        "linux.journald",
        "5 учебных отказов за 2 минуты. Сервер и IP.",
        "medium",
        "threshold",
    ),
    Rule(
        "ssh_real_failed_login_v1",
        "Реальные неуспешные входы SSH",
        "linux.journald / windows.openssh",
        "5 реальных отказов за 2 минуты. Сервер и IP.",
        "medium",
        "threshold",
    ),
    Rule(
        "windows_failed_login_v1",
        "Неуспешные входы Windows",
        "windows.security",
        "5 отказов за 5 минут. Сервер и учётная запись.",
        "medium",
        "threshold",
        4625,
    ),
    Rule(
        "nginx_http_404_burst_v1",
        "Серия HTTP 404",
        "nginx.access",
        "Обнаружение серии запросов к отсутствующим ресурсам.",
        "medium",
        "threshold",
    ),
)


def signature(
    rule_id,
    title,
    event_id,
    event_type,
    severity="medium",
    source="windows.security",
    group_sid=None,
):
    return Rule(
        id=rule_id,
        title=title,
        source=source,
        description=f"Регистрация события Windows {event_id}",
        severity=severity,
        method="signature",
        event_id=event_id,
        event_type=event_type,
        group_sid=group_sid,
    )


WINDOWS_SIGNATURES = (
    signature(
        "windows_user_created_v1",
        "Создание учётной записи",
        4720,
        "user_created",
    ),
    signature(
        "windows_user_deleted_v1",
        "Удаление учётной записи",
        4726,
        "user_deleted",
    ),
    signature(
        "windows_admin_group_added_v1",
        "Добавление пользователя в администраторы",
        4732,
        "group_member_added",
        severity="high",
        group_sid="S-1-5-32-544",
    ),
    signature(
        "windows_account_locked_v1",
        "Блокировка учётной записи",
        4740,
        "account_locked",
    ),
    signature(
        "windows_service_installed_v1",
        "Установка новой службы",
        7045,
        "service_installed",
        source="windows.system",
    ),
    signature(
        "windows_audit_log_cleared_v1",
        "Очистка журнала безопасности",
        1102,
        "audit_log_cleared",
        severity="high",
    ),
    signature(
        "windows_event_logging_stopped_v1",
        "Остановка журналирования",
        1100,
        "event_logging_stopped",
    ),
    signature(
        "windows_audit_events_dropped_v1",
        "Потеря событий аудита",
        1101,
        "audit_events_dropped",
    ),
    signature(
        "windows_user_right_granted_v1",
        "Назначение системного права",
        4717,
        "user_right_granted",
    ),
    signature(
        "windows_user_right_removed_v1",
        "Отзыв системного права",
        4718,
        "user_right_removed",
    ),
)

WINDOWS_SEQUENCES = (
    Rule(
        id="windows_user_created_then_admin_v1",
        title="Создание пользователя с назначением административных привилегий",
        source="windows.security",
        description=(
            "Создание пользователя (4720) и последующее "
            "добавление в группу администраторов (4732) "
            "в течение 5 минут. Корреляция по серверу и SID."
        ),
        severity="high",
        method="sequence",
        group_sid="S-1-5-32-544",
    ),
)

SSH_SEQUENCES = (
    Rule(
        id="ssh_failed_then_success_v1",
        title="Успешный SSH-вход после серии отказов",
        source="linux.journald / windows.openssh",
        description=(
            "Не менее 5 отказов за 2 минуты и успешная "
            "аутентификация в течение следующих 5 минут. "
            "Совпадение сервера, источника, IP и пользователя."
        ),
        severity="high",
        method="sequence",
    ),
)


POWERSHELL_RULES = (
    Rule(
        id="powershell_encoded_command_v1",
        title="Закодированная команда PowerShell",
        source="windows.security / windows.powershell",
        description=(
            "Обнаружение параметров закодированных команд "
            "в событиях создания процессов 4688 "
            "и сценариях PowerShell 4104."
        ),
        severity="medium",
        method="signature",
    ),
    Rule(
        id="powershell_download_v1",
        title="Сетевая загрузка через PowerShell",
        source="windows.powershell",
        description="Обнаружение команд сетевой загрузки.",
        severity="medium",
        method="signature",
        event_id=4104,
    ),
    Rule(
        id="powershell_defender_tamper_v1",
        title="Изменение параметров Windows Defender",
        source="windows.powershell",
        description="Признаки изменения чувствительных параметров антивирусной защиты.",
        severity="high",
        method="signature",
        event_id=4104,
    ),
    Rule(
        id="powershell_logging_tamper_v1",
        title="Изменение журналирования PowerShell",
        source="windows.powershell",
        description="Признаки изменения параметров регистрации сценариев и модулей.",
        severity="high",
        method="signature",
        event_id=4104,
    ),
    Rule(
        id="powershell_download_execute_v1",
        title="Загрузка и динамическое выполнение кода",
        source="windows.powershell",
        description="Сочетание признаков загрузки и динамического выполнения в одном сценарии.",
        severity="high",
        method="signature",
        event_id=4104,
    ),
)

LINUX_AUDIT_RULES = (
    Rule(
        id="linux_identity_change_v1",
        title="Изменение файлов учётных записей Linux",
        source="linux.auditd",
        description="Успешные операции аудита записи или изменения атрибутов файлов учётных записей и групп.",
        severity="medium",
        method="signature",
    ),
    Rule(
        id="linux_sudo_config_change_v1",
        title="Операции с конфигурацией sudo",
        source="linux.auditd",
        description="Успешные аудитируемые операции с файлами и каталогами конфигурации sudo.",
        severity="high",
        method="signature",
    ),
    Rule(
        id="linux_ssh_config_change_v1",
        title="Операции с конфигурацией SSH",
        source="linux.auditd",
        description="Успешные аудитируемые операции с конфигурацией SSH-сервера.",
        severity="high",
        method="signature",
    ),
    Rule(
        id="linux_systemd_config_change_v1",
        title="Операции с конфигурацией Systemd",
        source="linux.auditd",
        description="Успешные аудитируемые операции в каталоге системных служб.",
        severity="medium",
        method="signature",
    ),
    Rule(
        id="linux_audit_config_change_v1",
        title="Операции с конфигурацией Auditd",
        source="linux.auditd",
        description="Успешные аудитируемые операции с файлами конфигурации аудита Linux.",
        severity="high",
        method="signature",
    ),
)


LINUX_SUDO_RULES = (
    Rule(
        id="linux_sudo_root_command_v1",
        title="Принятие команды sudo от имени root",
        source="linux.journald",
        description="Регистрация разрешённой команды sudo от имени root. Не является самостоятельным доказательством атаки.",
        severity="low",
        method="signature",
    ),
    Rule(
        id="linux_sudo_access_denied_v1",
        title="Отказ в предоставлении привилегий sudo",
        source="linux.journald",
        description="Обнаружение отказа в доступе согласно политике sudo.",
        severity="medium",
        method="signature",
    ),
    Rule(
        id="linux_sudo_failed_auth_v1",
        title="Серия ошибок аутентификации sudo",
        source="linux.journald",
        description="Три отдельные ошибки аутентификации за 120 секунд. Совпадение сервера, агента и пользователя.",
        severity="medium",
        method="threshold",
    ),
    Rule(
        id="linux_sudo_failed_then_root_v1",
        title="Открытие root-сессии после серии отказов sudo",
        source="linux.journald",
        description="Три ошибки за 120 секунд и открытие root-сессии в течение следующих 300 секунд. Совпадение сервера, агента и пользователя.",
        severity="high",
        method="sequence",
    ),
)


NGINX_SECURITY_RULES = (
    Rule(
        id="nginx_http_access_denied_burst_v1",
        title="Серия отказов HTTP 401/403",
        source="nginx.access",
        description="Не менее 5 ответов HTTP 401 или 403 за 120 секунд. Совпадение сервера и IP.",
        severity="medium",
        method="threshold",
    ),
    Rule(
        id="nginx_http_5xx_burst_v1",
        title="Серия серверных ошибок HTTP 5xx",
        source="nginx.access",
        description="Не менее 5 ответов HTTP 500-599 за 120 секунд на одном сервере в одном контейнере.",
        severity="medium",
        method="threshold",
    ),
    Rule(
        id="nginx_web_scan_v1",
        title="Признаки сканирования веб-ресурсов",
        source="nginx.access",
        description="Не менее 5 различных путей с ответами 403 или 404 за 120 секунд. Совпадение сервера и IP.",
        severity="medium",
        method="threshold",
    ),
    Rule(
        id="nginx_suspicious_request_v1",
        title="Подозрительный HTTP-запрос",
        source="nginx.access",
        description="Признаки обхода каталогов или обращения к чувствительным ресурсам. Не доказывает успешную эксплуатацию.",
        severity="high",
        method="signature",
    ),
)



DOCKER_RULES = (
    Rule(
        id="docker_container_created_v1",
        title="Создание Docker-контейнера",
        source="docker.container",
        description="Регистрация создания контейнера. "
                    "Не является самостоятельным доказательством атаки.",
        severity="low",
        method="signature",
    ),
    Rule(
        id="docker_container_destroyed_v1",
        title="Удаление Docker-контейнера",
        source="docker.container",
        description="Обнаружение удаления контейнера Docker.",
        severity="medium",
        method="signature",
    ),
    Rule(
        id="docker_container_abnormal_exit_v1",
        title="Аномальное завершение Docker-контейнера",
        source="docker.container",
        description="Ненулевой код завершения, кроме 137 и 143, "
                    "либо событие OOM.",
        severity="medium",
        method="signature",
    ),
    Rule(
        id="docker_container_restart_burst_v1",
        title="Серия перезапусков Docker-контейнера",
        source="docker.container",
        description="Не менее трёх событий restart за 300 секунд. "
                    "Совпадение сервера и идентификатора контейнера.",
        severity="high",
        method="threshold",
    ),
)


ALL_RULES = (
    EXISTING_RULES
    + WINDOWS_SIGNATURES
    + WINDOWS_SEQUENCES
    + SSH_SEQUENCES
    + POWERSHELL_RULES
    + LINUX_AUDIT_RULES
    + LINUX_SUDO_RULES
    + NGINX_SECURITY_RULES
    + DOCKER_RULES
)

RULES_BY_ID = {
    rule.id: rule
    for rule in ALL_RULES
}
