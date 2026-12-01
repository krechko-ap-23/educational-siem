"""Подготовка агрегированных данных для SOC Dashboard."""

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Agent, Alert, Event, Server


EVENT_SEVERITIES = (
    "debug",
    "info",
    "warning",
    "error",
    "critical",
)


def hourly_counts(
    db: Session,
    timestamp,
    since: datetime,
    now: datetime,
) -> dict:
    """Агрегация записей в часовые интервалы."""

    bucket = func.date_bin(
        timedelta(hours=1),
        timestamp,
        since,
    )

    statement = (
        select(bucket, func.count())
        .where(
            timestamp >= since,
            timestamp < now,
        )
        .group_by(bucket)
        .order_by(bucket)
    )

    return {
        hour.astimezone(timezone.utc): int(count)
        for hour, count in db.execute(statement)
    }


def build_dashboard(
    db: Session,
    since: datetime,
    now: datetime,
) -> dict:
    """Формирование аналитики за последние 24 часа."""

    # Динамика событий и оповещений.
    event_hours = hourly_counts(
        db, Event.received_at, since, now
    )

    alert_hours = hourly_counts(
        db, Alert.created_at, since, now
    )

    timeline = []

    for offset in range(24):
        hour = since + timedelta(hours=offset)

        timeline.append({
            "label": hour.strftime("%H:%M"),
            "timestamp": hour.isoformat(),
            "events": event_hours.get(hour, 0),
            "alerts": alert_hours.get(hour, 0),
        })

    # Распределение событий по критичности.
    severity_counts = dict(
        db.execute(
            select(Event.severity, func.count())
            .where(
                Event.received_at >= since,
                Event.received_at < now,
            )
            .group_by(Event.severity)
        ).all()
    )

    severities = [
        {
            "name": severity,
            "count": severity_counts.get(severity, 0),
        }
        for severity in EVENT_SEVERITIES
    ]

    # Наиболее активные типы источников событий.
    source_count = func.count()

    sources = db.execute(
        select(
            Event.source.label("name"),
            source_count.label("count"),
        )
        .where(
            Event.received_at >= since,
            Event.received_at < now,
        )
        .group_by(Event.source)
        .order_by(source_count.desc(), Event.source)
        .limit(6)
    ).mappings().all()

    # Наиболее часто срабатывающие правила.
    rule_count = func.count()

    top_rules = db.execute(
        select(
            Alert.rule_id.label("rule_id"),
            rule_count.label("count"),
        )
        .where(
            Alert.created_at >= since,
            Alert.created_at < now,
        )
        .group_by(Alert.rule_id)
        .order_by(rule_count.desc(), Alert.rule_id)
        .limit(5)
    ).mappings().all()

    # Статистика зарегистрированных агентов.
    total_agents, enabled_agents, seen_agents = db.execute(
        select(
            func.count(),
            func.count().filter(
                Agent.is_active.is_(True)
            ),
            func.count().filter(
                Agent.is_active.is_(True),
                Agent.last_seen_at >= since,
                Agent.last_seen_at < now,
            ),
        ).select_from(Agent)
    ).one()

    # Последние оповещения за 24 часа.
    recent_alerts = db.execute(
        select(
            Alert.id,
            Alert.rule_id,
            Alert.created_at,
            Alert.status,
            Alert.synthetic,
            Server.hostname,
        )
        .join(Server, Server.id == Alert.server_id)
        .where(
            Alert.created_at >= since,
            Alert.created_at < now,
        )
        .order_by(
            Alert.created_at.desc(),
            Alert.id.desc(),
        )
        .limit(5)
    ).mappings().all()

    return {
        "timeline": timeline,
        "severities": severities,
        "sources": sources,
        "top_rules": top_rules,
        "recent_alerts": recent_alerts,
        "agents": {
            "total": total_agents,
            "enabled": enabled_agents,
            "disabled": total_agents - enabled_agents,
            "seen_24h": seen_agents,
        },
        "updated_at": now.isoformat(),
    }
