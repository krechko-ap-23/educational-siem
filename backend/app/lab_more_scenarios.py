IP = "192.0.2.10"
USER_SID = "S-1-5-21-100-200-300-1001"
OTHER_SID = "S-1-5-21-100-200-300-1002"
ADMIN_SID = "S-1-5-32-544"


def windows_event(event_id, record_id, data):
    return {
        "event_id": event_id,
        "record_id": record_id,
        "provider": "Microsoft-Windows-Security-Auditing",
        "log_name": "Security",
        "event_data": data,
        "synthetic": False,
    }


def windows_failures(count):
    return [
        windows_event(
            4625,
            index + 1,
            {
                "TargetUserName": "lab-user",
                "TargetDomainName": "LAB",
                "LogonType": "3",
                "IpAddress": IP,
                "Status": "0xc000006d",
            },
        )
        for index in range(count)
    ]


def ssh_failures(count):
    return [
        {
            "event_type": "authentication_failure",
            "service": "ssh",
            "outcome": "failure",
            "username": "lab-user",
            "src_ip": IP,
            "synthetic": False,
        }
        for _ in range(count)
    ]


def windows_sequence(member_sid):
    return [
        windows_event(
            4720,
            1,
            {
                "TargetUserName": "lab-user",
                "TargetDomainName": "LAB",
                "TargetSid": USER_SID,
                "TargetUserSid": USER_SID,
            },
        ),
        windows_event(
            4732,
            2,
            {
                "TargetUserName": "Administrators",
                "TargetDomainName": "BUILTIN",
                "TargetSid": ADMIN_SID,
                "MemberSid": member_sid,
                "MemberName": "LAB\\lab-user",
            },
        ),
    ]


def extra_scenarios(Scenario):
    items = {}

    def add(
        scenario_id, title, rule_id,
        method, source, payloads, expected,
    ):
        count = len(payloads)

        items[scenario_id] = Scenario(
            id=scenario_id,
            title=title,
            offsets=tuple(index * 10 for index in range(count)),
            ips=(IP,) * count,
            expected_windows=expected,
            rule_id=rule_id,
            method=method,
            source=source,
            payloads=tuple(payloads),
        )

    for count, suffix, expected in (
        (5, "positive", 1),
        (4, "negative", 0),
    ):
        add(
            f"windows_failed_login_{suffix}",
            f"Windows: {count} неудачных входов",
            "windows_failed_login_v1",
            "threshold",
            "windows.security",
            windows_failures(count),
            expected,
        )

        add(
            f"ssh_real_failed_login_{suffix}",
            f"SSH: проверка рабочего правила, {count} отказов",
            "ssh_real_failed_login_v1",
            "threshold",
            "linux.journald",
            ssh_failures(count),
            expected,
        )

    add(
        "windows_admin_sequence_positive",
        "Windows: создание пользователя и назначение прав",
        "windows_user_created_then_admin_v1",
        "sequence",
        "windows.security",
        windows_sequence(USER_SID),
        1,
    )

    add(
        "windows_admin_sequence_negative",
        "Windows: несовпадающие SID пользователей",
        "windows_user_created_then_admin_v1",
        "sequence",
        "windows.security",
        windows_sequence(OTHER_SID),
        0,
    )

    return items
