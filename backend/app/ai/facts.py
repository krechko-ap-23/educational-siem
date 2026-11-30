def extract_facts(context):
    evidence = context["evidence"]

    facts = []

    def add(text, events):
        if not events:
            return

        facts.append({
            "id": f"F{len(facts) + 1}",
            "text": text,
            "evidence": [
                event["ref"] for event in events
            ],
        })

    add(
        f"Доступно связанных событий: {len(evidence)}.",
        evidence,
    )

    for outcome, title in (
        ("failure", "Неуспешных аутентификаций"),
        ("success", "Успешных аутентификаций"),
    ):
        matches = [
            event for event in evidence
            if event["fields"].get("outcome") == outcome
            and (
                event["fields"].get("event_type") in (
                    "authentication_success",
                    "authentication_failure",
                )
                or event["fields"].get("service") == "ssh"
            )
        ]

        add(f"{title}: {len(matches)}.", matches)

    for field, title in (
        ("src_ip", "IP-адрес источника"),
        ("username", "Учётная запись"),
        ("service", "Служба"),
        ("event_type", "Тип события"),
    ):
        groups = {}

        for event in evidence:
            value = event["fields"].get(field)

            if isinstance(value, str) and value:
                groups.setdefault(value, []).append(event)

        for value, events in sorted(groups.items()):
            add(
                f"{title}: {value}.",
                events,
            )

    if evidence:
        add(
            "Первое доступное событие: "
            + evidence[0]["occurred_at"],
            [evidence[0]],
        )

        add(
            "Последнее доступное событие: "
            + evidence[-1]["occurred_at"],
            [evidence[-1]],
        )

    return facts
