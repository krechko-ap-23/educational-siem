import csv
import io
import re

from datetime import datetime, timezone

from app.rule_catalog import RULES_BY_ID
from app.risk_score import alert_risk


MAX_REPORT_ROWS = 10000


def safe_csv_cell(value):
    if value is None:
        return ""

    text = str(value)

    if isinstance(value, str) and (
        text.startswith(("\t", "\r", "\n"))
        or re.match(r"^[\s\ufeff]*[=+\-@]", text)
    ):
        return "'" + text

    return text


def utc_timestamp(value):
    return value.astimezone(timezone.utc).isoformat()


def render_csv(headers, rows):
    output = io.StringIO(newline="")

    writer = csv.writer(
        output,
        delimiter=";",
        quoting=csv.QUOTE_ALL,
        lineterminator="\r\n",
    )

    writer.writerow(headers)

    for row in rows:
        writer.writerow([
            safe_csv_cell(value)
            for value in row
        ])

    return output.getvalue().encode("utf-8-sig")


def alerts_csv(rows):
    headers = [
        "ID оповещения",
        "Создано UTC",
        "Сервер",
        "ID правила",
        "Название правила",
        "Приоритет",
        "Метод",
        "Risk Score",
        "Уровень риска",
        "MITRE ATT&CK",
        "Объект",
        "IP источника",
        "Количество событий",
        "Начало окна UTC",
        "Конец окна UTC",
        "Статус",
        "Тип оповещения",
    ]

    def records():
        for alert, hostname in rows:
            rule = RULES_BY_ID.get(alert.rule_id)
            risk = alert_risk(alert)

            techniques = (
                ", ".join(sorted({
                    item.technique_id
                    for item in rule.attack_mappings
                }))
                if rule else ""
            )

            yield [
                alert.id,
                utc_timestamp(alert.created_at),
                hostname,
                alert.rule_id,
                rule.title if rule else "",
                rule.severity if rule else "",
                rule.method if rule else "",
                risk.score if risk.known else None,
                risk.label,
                techniques,
                alert.subject_key,
                alert.src_ip,
                alert.event_count,
                utc_timestamp(alert.window_start),
                utc_timestamp(alert.window_end),
                alert.status,
                "synthetic" if alert.synthetic else "collected",
            ]

    return render_csv(headers, records())


def lab_runs_csv(runs):
    headers = [
        "ID эксперимента",
        "Создано UTC",
        "ID сценария",
        "ID правила",
        "Название",
        "Оператор",
        "Количество событий",
        "Ожидаемый результат",
        "Фактический результат",
        "PASS/FAIL",
    ]

    return render_csv(headers, (
        [
            run.id,
            utc_timestamp(run.created_at),
            run.scenario_id,
            run.rule_id,
            run.title,
            run.actor,
            run.event_count,
            run.expected_windows,
            run.actual_windows,
            "PASS" if run.passed else "FAIL",
        ]
        for run in runs
    ))


def report_filename(report_type):
    stamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d-%H%M%SZ"
    )
    return f"siem-{report_type}-{stamp}.csv"


def csv_download(content, report_type):
    from fastapi.responses import Response

    return Response(
        content=content,
        media_type="text/csv",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{report_filename(report_type)}"'
            ),
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
