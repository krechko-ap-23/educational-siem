from dataclasses import dataclass


ATTACK_VERSION = "20.1"
ATTACK_REVIEW_DATE = "2026-12-02"

ATTACK_VERSION_SOURCE = (
    "https://attack.mitre.org/resources/versions/"
)

TACTICS = {
    "TA0043": ("Reconnaissance", "Разведка"),
    "TA0042": ("Resource Development", "Подготовка ресурсов"),
    "TA0001": ("Initial Access", "Первоначальный доступ"),
    "TA0002": ("Execution", "Выполнение"),
    "TA0003": ("Persistence", "Закрепление"),
    "TA0004": ("Privilege Escalation", "Повышение привилегий"),
    "TA0005": ("Stealth", "Сокрытие действий"),
    "TA0112": ("Defense Impairment", "Нарушение работы защиты"),
    "TA0006": ("Credential Access", "Получение учётных данных"),
    "TA0007": ("Discovery", "Изучение системы"),
    "TA0008": ("Lateral Movement", "Перемещение по сети"),
    "TA0009": ("Collection", "Сбор данных"),
    "TA0011": ("Command and Control", "Управление"),
    "TA0010": ("Exfiltration", "Вывод данных"),
    "TA0040": ("Impact", "Воздействие"),
}

TECHNIQUES = {
    "T1110": (
        "Brute Force",
        ("TA0006",),
    ),
    "T1078": (
        "Valid Accounts",
        ("TA0001", "TA0003", "TA0004", "TA0005"),
    ),
    "T1136": (
        "Create Account",
        ("TA0003",),
    ),
    "T1531": (
        "Account Access Removal",
        ("TA0040",),
    ),
    "T1098": (
        "Account Manipulation",
        ("TA0003", "TA0004"),
    ),
    "T1098.007": (
        "Additional Local or Domain Groups",
        ("TA0003", "TA0004"),
    ),
    "T1543.003": (
        "Windows Service",
        ("TA0003", "TA0004"),
    ),
    "T1543.002": (
        "Systemd Service",
        ("TA0003", "TA0004"),
    ),
    "T1685": (
        "Disable or Modify Tools",
        ("TA0112",),
    ),
    "T1685.001": (
        "Disable or Modify Windows Event Log",
        ("TA0112",),
    ),
    "T1685.004": (
        "Disable or Modify Linux Audit System Log",
        ("TA0112",),
    ),
    "T1685.005": (
        "Clear Windows Event Logs",
        ("TA0112",),
    ),
    "T1059.001": (
        "PowerShell",
        ("TA0002",),
    ),
    "T1027.010": (
        "Command Obfuscation",
        ("TA0005",),
    ),
    "T1105": (
        "Ingress Tool Transfer",
        ("TA0011",),
    ),
    "T1548.003": (
        "Sudo and Sudo Caching",
        ("TA0004",),
    ),
    "T1595": (
        "Active Scanning",
        ("TA0043",),
    ),
    "T1190": (
        "Exploit Public-Facing Application",
        ("TA0001",),
    ),
    "T1610": (
        "Deploy Container",
        ("TA0002",),
    ),
}


@dataclass(frozen=True)
class AttackMapping:
    technique_id: str
    tactic_id: str
    basis: str
    note: str

    @property
    def technique_name(self):
        return TECHNIQUES[self.technique_id][0]

    @property
    def tactic_name(self):
        return TACTICS[self.tactic_id][0]

    @property
    def tactic_title(self):
        return TACTICS[self.tactic_id][1]

    @property
    def technique_url(self):
        path = self.technique_id.replace(".", "/")
        return f"https://attack.mitre.org/techniques/{path}/"

    @property
    def basis_label(self):
        return {
            "signal": "Характерный признак",
            "context": "Контекстный индикатор",
        }[self.basis]


def signal(technique, tactic, note):
    return AttackMapping(
        technique, tactic, "signal", note
    )


def context(technique, tactic, note):
    return AttackMapping(
        technique, tactic, "context", note
    )


RULE_MAPPINGS = {
    "ssh_failed_login_v1": (
        signal(
            "T1110", "TA0006",
            "Синтетическая серия отказов SSH. "
            "Только учебное моделирование подбора пароля.",
        ),
    ),
    "ssh_real_failed_login_v1": (
        signal(
            "T1110", "TA0006",
            "Повторяющиеся ошибки SSH-аутентификации. "
            "Намерение нарушителя не установлено.",
        ),
    ),
    "windows_failed_login_v1": (
        signal(
            "T1110", "TA0006",
            "Серия событий 4625 может указывать "
            "на подбор учётных данных.",
        ),
    ),
    "windows_user_created_v1": (
        signal(
            "T1136", "TA0003",
            "Событие 4720 фиксирует создание учётной записи. "
            "Не устанавливает цель её создания.",
        ),
    ),
    "windows_user_deleted_v1": (
        context(
            "T1531", "TA0040",
            "Удаление учётной записи может ограничить доступ "
            "пользователя. Возможны плановые операции.",
        ),
    ),
    "windows_admin_group_added_v1": (
        signal(
            "T1098.007", "TA0004",
            "Добавление пользователя в группу администраторов.",
        ),
    ),
    "windows_service_installed_v1": (
        signal(
            "T1543.003", "TA0003",
            "Событие установки Windows-службы. "
            "Назначение службы требует проверки.",
        ),
    ),
    "windows_audit_log_cleared_v1": (
        signal(
            "T1685.005", "TA0112",
            "Событие 1102 фиксирует очистку журнала безопасности.",
        ),
    ),
    "windows_event_logging_stopped_v1": (
        context(
            "T1685.001", "TA0112",
            "Остановка журналирования может снижать видимость "
            "событий. Причина остановки не определена.",
        ),
    ),
    "windows_user_right_granted_v1": (
        context(
            "T1098", "TA0004",
            "Назначение системного права может изменить "
            "привилегии учётной записи.",
        ),
    ),
    "windows_user_created_then_admin_v1": (
        signal(
            "T1136", "TA0003",
            "Создание учётной записи.",
        ),
        signal(
            "T1098.007", "TA0004",
            "Последующее включение созданной записи "
            "в группу администраторов.",
        ),
    ),
    "ssh_failed_then_success_v1": (
        signal(
            "T1110", "TA0006",
            "Успешная аутентификация после серии отказов.",
        ),
        context(
            "T1078", "TA0001",
            "Возможное использование подобранных учётных данных. "
            "Компрометация и первоначальный доступ не доказаны.",
        ),
    ),
    "powershell_encoded_command_v1": (
        signal(
            "T1059.001", "TA0002",
            "Признаки запуска команд через PowerShell.",
        ),
        signal(
            "T1027.010", "TA0005",
            "Обнаружена закодированная команда. "
            "Кодирование само по себе может быть легитимным.",
        ),
    ),
    "powershell_download_v1": (
        context(
            "T1105", "TA0011",
            "Обнаружены признаки сетевой загрузки. "
            "Успешное получение вредоносного файла не доказано.",
        ),
    ),
    "powershell_defender_tamper_v1": (
        signal(
            "T1685", "TA0112",
            "Признаки изменения чувствительных параметров "
            "антивирусной защиты.",
        ),
    ),
    "powershell_logging_tamper_v1": (
        context(
            "T1685.001", "TA0112",
            "Признаки изменения регистрации сценариев "
            "PowerShell. Фактический результат требует проверки.",
        ),
    ),
    "powershell_download_execute_v1": (
        context(
            "T1105", "TA0011",
            "Признаки сетевой загрузки в сценарии.",
        ),
        signal(
            "T1059.001", "TA0002",
            "Сочетание загрузки и динамического выполнения. "
            "Успешность выполнения не подтверждена.",
        ),
    ),
    "linux_sudo_config_change_v1": (
        context(
            "T1548.003", "TA0004",
            "Операции с конфигурацией sudo могут изменять "
            "условия предоставления привилегий.",
        ),
    ),
    "linux_systemd_config_change_v1": (
        context(
            "T1543.002", "TA0003",
            "Изменения конфигурации служб Systemd могут "
            "использоваться для закрепления.",
        ),
    ),
    "linux_audit_config_change_v1": (
        context(
            "T1685.004", "TA0112",
            "Операции с конфигурацией Auditd. "
            "Фактическое отключение аудита не доказано.",
        ),
    ),
    "linux_sudo_failed_then_root_v1": (
        signal(
            "T1548.003", "TA0004",
            "Открытие root-сессии после серии ошибок sudo. "
            "Возможна обычная ошибка пользователя.",
        ),
    ),
    "nginx_web_scan_v1": (
        context(
            "T1595", "TA0043",
            "Запросы к разным отсутствующим или закрытым путям. "
            "Возможная разведка веб-ресурсов.",
        ),
    ),
    "nginx_suspicious_request_v1": (
        context(
            "T1190", "TA0001",
            "Подозрительные обращения к веб-приложению. "
            "Применимость зависит от доступности сервиса "
            "нарушителю. Эксплуатация не доказана.",
        ),
    ),
    "docker_container_created_v1": (
        context(
            "T1610", "TA0002",
            "Создание контейнера является частью развёртывания. "
            "Запуск вредоносного кода не подтверждён.",
        ),
    ),
}


UNMAPPED_REASONS = {
    "nginx_http_404_burst_v1":
        "Ошибки 404 сами по себе не определяют технику атаки.",

    "windows_account_locked_v1":
        "Блокировка может быть штатным результатом политики.",

    "windows_audit_events_dropped_v1":
        "Потеря событий не доказывает вмешательство в аудит.",

    "windows_user_right_removed_v1":
        "Отзыв права не обязательно лишает доступа к аккаунту.",

    "linux_identity_change_v1":
        "Недостаточно сведений о содержании изменений.",

    "linux_ssh_config_change_v1":
        "Операция с конфигурацией не определяет конкретный способ атаки.",

    "linux_sudo_root_command_v1":
        "Штатное использование sudo не является доказательством злоупотребления.",

    "linux_sudo_access_denied_v1":
        "Фиксируется отказ политики, а не успешное получение привилегий.",

    "linux_sudo_failed_auth_v1":
        "Ошибки локальной аутентификации допускают штатные причины.",

    "nginx_http_access_denied_burst_v1":
        "Ответы 401 и 403 не определяют механизм атаки.",

    "nginx_http_5xx_burst_v1":
        "Серверные ошибки могут иметь эксплуатационные причины.",

    "docker_container_destroyed_v1":
        "Удаление контейнера не доказывает нарушение доступности.",

    "docker_container_abnormal_exit_v1":
        "Аномальное завершение не устанавливает причину.",

    "docker_container_restart_burst_v1":
        "Перезапуски могут быть следствием ошибок приложения.",
}


TRAINING_ONLY_RULES = {
    "ssh_failed_login_v1",
}


def get_attack_mappings(rule_id):
    return RULE_MAPPINGS.get(rule_id, ())


def get_unmapped_reason(rule_id):
    return UNMAPPED_REASONS.get(
        rule_id,
        "Для правила нет проверенного сопоставления.",
    )


def build_attack_coverage(rules, states=None):
    states = states or {}

    rows = [
        {
            "rule": rule,
            "mappings": get_attack_mappings(rule.id),
            "enabled": states.get(rule.id, True),
            "training": rule.id in TRAINING_ONLY_RULES,
        }
        for rule in rules
    ]

    mapped = [
        row for row in rows
        if row["mappings"]
    ]

    unmapped = [
        row for row in rows
        if not row["mappings"]
    ]

    active_real = [
        row for row in mapped
        if row["enabled"] and not row["training"]
    ]

    technique_ids = {
        item.technique_id
        for row in mapped
        for item in row["mappings"]
    }

    tactics = []

    for tactic_id, (name, title) in TACTICS.items():
        matching = [
            row for row in mapped
            if any(
                item.tactic_id == tactic_id
                for item in row["mappings"]
            )
        ]

        techniques = {
            item.technique_id
            for row in matching
            for item in row["mappings"]
            if item.tactic_id == tactic_id
        }

        tactics.append({
            "id": tactic_id,
            "name": name,
            "title": title,
            "rule_count": len(matching),
            "technique_count": len(techniques),
            "active_real_count": sum(
                row["enabled"] and not row["training"]
                for row in matching
            ),
        })

    return {
        "total_rules": len(rows),
        "mapped_rules": len(mapped),
        "unmapped_rules": len(unmapped),
        "active_real_rules": len(active_real),
        "technique_count": len(technique_ids),
        "tactic_count": sum(
            row["rule_count"] > 0
            for row in tactics
        ),
        "total_tactics": len(TACTICS),
        "tactics": tactics,
        "rows": rows,
    }
