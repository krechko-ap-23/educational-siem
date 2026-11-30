from collections import defaultdict
from datetime import datetime

from app.ai.facts import extract_facts


ADMIN_GROUP_SID = "S-1-5-32-544"


def extract_facts_v2(context):
    facts = extract_facts(context)
    evidence = context["evidence"]

    def add(text, events):
        refs = list(dict.fromkeys(
            event["ref"] for event in events
        ))

        if refs:
            facts.append({
                "id": f"F{len(facts) + 1}",
                "text": text,
                "evidence": refs,
            })

    # Windows Security events

    windows = [
        e for e in evidence
        if e["source"] == "windows.security"
    ]

    for event in windows:
        fields = event["fields"]
        event_id = fields.get("event_id")

        if isinstance(event_id, int):
            add(
                f"Windows Event ID: {event_id}.",
                [event],
            )

        actor = fields.get("actor_username")

        if actor:
            add(
                f"Учётная запись инициатора: {actor}.",
                [event],
            )

        if event_id == 4720:
            username = fields.get("target_username")
            sid = fields.get("target_sid")

            if username and sid:
                add(
                    f"Создан пользователь {username}, "
                    f"SID: {sid}.",
                    [event],
                )

        elif event_id == 4732:
            member_sid = fields.get("member_sid")
            group_sid = fields.get("group_sid")

            if member_sid and group_sid:
                add(
                    f"Участник с SID {member_sid} "
                    f"добавлен в группу {group_sid}.",
                    [event],
                )

                if group_sid == ADMIN_GROUP_SID:
                    add(
                        "Целевая группа является встроенной "
                        "группой администраторов Windows.",
                        [event],
                    )

    # Correlation by SID and event chronology

    created = [
        e for e in windows
        if e["fields"].get("event_id") == 4720
    ]

    added = [
        e for e in windows
        if e["fields"].get("event_id") == 4732
        and e["fields"].get("group_sid")
            == ADMIN_GROUP_SID
    ]

    for first in created:
        sid = first["fields"].get("target_sid")

        if not sid:
            continue

        for second in added:
            if sid != second["fields"].get("member_sid"):
                continue

            delta = (
                datetime.fromisoformat(second["occurred_at"])
                - datetime.fromisoformat(first["occurred_at"])
            ).total_seconds()

            if not 0 <= delta <= 300:
                continue

            username = first["fields"].get(
                "target_username", sid
            )

            add(
                f"Пользователь {username} добавлен "
                "в группу администраторов после создания. "
                f"Совпадение SID подтверждено. "
                f"Интервал: {delta:.3f} с.",
                [first, second],
            )

    # Process creation and PowerShell indicators

    for event in windows:
        fields = event["fields"]

        if fields.get("event_id") != 4688:
            continue

        process = fields.get("process_name")

        if process:
            name = process.replace(
                "\\", "/"
            ).split("/")[-1]

            add(
                f"Зарегистрировано создание процесса {name}.",
                [event],
            )

        if fields.get("encoded_command_present") is True:
            add(
                "В командной строке процесса присутствует "
                "параметр -EncodedCommand.",
                [event],
            )

    # HTTP evidence

    http = [
        e for e in evidence
        if e["source"] == "nginx.access"
    ]

    status_groups = defaultdict(list)
    method_groups = defaultdict(list)

    for event in http:
        fields = event["fields"]

        code = fields.get("status_code")
        method = fields.get("http_method")

        if type(code) is int and 100 <= code <= 599:
            status_groups[code].append(event)

        if method:
            method_groups[method].append(event)

    for code, events in sorted(status_groups.items()):
        add(
            f"Ответов с HTTP-кодом {code}: {len(events)}.",
            events,
        )

    for method, events in sorted(method_groups.items()):
        add(
            f"HTTP-запросов методом {method}: {len(events)}.",
            events,
        )

    with_paths = [
        e for e in http
        if isinstance(e["fields"].get("url_path"), str)
        and e["fields"]["url_path"]
    ]

    paths = {
        e["fields"]["url_path"]
        for e in with_paths
    }

    if paths:
        add(
            f"Различных представленных URL-путей: {len(paths)}.",
            with_paths,
        )

    return facts
