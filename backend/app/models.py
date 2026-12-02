from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    func,
    text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class Server(Base):
    __tablename__ = "servers"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    hostname: Mapped[str] = mapped_column(String(255), unique=True)
    ip_address: Mapped[str | None] = mapped_column(String(45))
    description: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class Agent(Base):
    __tablename__ = "agents"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    server_id: Mapped[UUID] = mapped_column(
        ForeignKey("servers.id", ondelete="RESTRICT"), index=True
    )
    name: Mapped[str] = mapped_column(String(100))
    version: Mapped[str | None] = mapped_column(String(50))
    last_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )
    token_hash: Mapped[str | None] = mapped_column(
        String(64), unique=True
    )
    is_active: Mapped[bool] = mapped_column(
        default=True, server_default="true"
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('debug', 'info', 'warning', 'error', 'critical')",
            name="ck_events_severity",
        ),
        Index("ix_events_agent_occurred", "agent_id", "occurred_at"),
        Index("ix_events_occurred_at", "occurred_at"),
        Index(
            "uq_events_journald_cursor",
            "agent_id",
            text("(payload ->> 'journal_cursor')"),
            unique=True,
            postgresql_where=text(
                "source = 'linux.journald' "
                "AND NULLIF(payload ->> 'journal_cursor', '') IS NOT NULL"
            ),
        ),
        Index(
            "uq_events_docker_log_id",
            "agent_id",
            text("(payload ->> 'docker_log_id')"),
            unique=True,
            postgresql_where=text(
                "source IN ("
                "'nginx.access', "
                "'nginx.error', "
                "'docker.container'"
                ") "
                "AND NULLIF(payload ->> 'docker_log_id', '') "
                "IS NOT NULL"
            ),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    agent_id: Mapped[UUID] = mapped_column(
        ForeignKey("agents.id", ondelete="RESTRICT")
    )
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    severity: Mapped[str] = mapped_column(String(16))
    source: Mapped[str] = mapped_column(String(100))
    message: Mapped[str] = mapped_column(Text)
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default="{}"
    )


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint(
            "rule_id",
            "server_id",
            "subject_key",
            "synthetic",
            "window_end",
            name="uq_alerts_rule_window",
        ),
        CheckConstraint(
            "event_count >= 1",
            name="ck_alerts_event_count",
        ),
        CheckConstraint(
            "window_start <= window_end",
            name="ck_alerts_window_order",
        ),
        Index("ix_alerts_created_at", "created_at"),
        CheckConstraint(
            "status IN ('new', 'in_progress', 'closed')",
            name="ck_alerts_status",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        primary_key=True, default=uuid4
    )
    rule_id: Mapped[str] = mapped_column(String(100))
    server_id: Mapped[UUID] = mapped_column(
        ForeignKey("servers.id", ondelete="RESTRICT")
    )
    src_ip: Mapped[str | None] = mapped_column(
        String(45), nullable=True
    )
    subject_key: Mapped[str] = mapped_column(
        String(255), nullable=False
    )
    synthetic: Mapped[bool] = mapped_column()
    window_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True)
    )
    window_end: Mapped[datetime] = mapped_column(
        DateTime(timezone=True)
    )
    event_count: Mapped[int] = mapped_column()
    evidence_ids: Mapped[list[str]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default="new",
    )


class AlertStatusHistory(Base):
    __tablename__ = "alert_status_history"
    __table_args__ = (
        CheckConstraint(
            "(previous_status = 'new' AND new_status = 'in_progress') OR "
            "(previous_status = 'in_progress' AND new_status = 'closed')",
            name="ck_alert_status_history_transition",
        ),
        CheckConstraint(
            "closure_note IS NULL OR new_status = 'closed'",
            name="ck_alert_status_history_closure_note",
        ),
        Index("ix_alert_status_history_alert_id_id", "alert_id", "id"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    alert_id: Mapped[UUID] = mapped_column(ForeignKey("alerts.id", ondelete="RESTRICT"))
    previous_status: Mapped[str] = mapped_column(String(16))
    new_status: Mapped[str] = mapped_column(String(16))
    actor: Mapped[str] = mapped_column(String(100))
    closure_note: Mapped[str | None] = mapped_column(String(500))
    changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.clock_timestamp()
    )


class LabRun(Base):
    __tablename__ = "lab_runs"
    __table_args__ = (
        CheckConstraint(
            "event_count >= 0 AND expected_windows >= 0 "
            "AND actual_windows >= 0",
            name="ck_lab_runs_counts",
        ),
        Index("ix_lab_runs_created_at", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(
        primary_key=True, default=uuid4
    )
    scenario_id: Mapped[str] = mapped_column(String(100))
    rule_id: Mapped[str] = mapped_column(String(100))
    title: Mapped[str] = mapped_column(String(255))
    actor: Mapped[str] = mapped_column(String(100))
    event_count: Mapped[int] = mapped_column()
    expected_windows: Mapped[int] = mapped_column()
    actual_windows: Mapped[int] = mapped_column()
    details: Mapped[dict[str, Any]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )

    @property
    def passed(self) -> bool:
        return self.expected_windows == self.actual_windows


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        CheckConstraint(
            "outcome IN ('success', 'denied', 'error')",
            name="ck_audit_logs_outcome",
        ),
        Index("ix_audit_logs_created_id", "created_at", "id"),
        Index("ix_audit_logs_action_created", "action", "created_at"),
    )

    id: Mapped[int] = mapped_column(
        BigInteger, primary_key=True
    )
    actor: Mapped[str] = mapped_column(String(100))
    action: Mapped[str] = mapped_column(String(100))
    outcome: Mapped[str] = mapped_column(String(16))
    target_type: Mapped[str | None] = mapped_column(String(100))
    target_id: Mapped[str | None] = mapped_column(String(255))
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.clock_timestamp(),
    )


class RuleSetting(Base):
    __tablename__ = "rule_settings"

    __table_args__ = (
        CheckConstraint(
            '(threshold IS NULL AND window_seconds IS NULL) OR (threshold IS NOT NULL AND window_seconds IS NOT NULL AND threshold BETWEEN 2 AND 100 AND window_seconds BETWEEN 10 AND 3600)',
            name="ck_rule_settings_parameters",
        ),
    )

    threshold: Mapped[int | None] = mapped_column()
    window_seconds: Mapped[int | None] = mapped_column()
    parameters_since: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )

    rule_id: Mapped[str] = mapped_column(
        String(100), primary_key=True
    )
    enabled: Mapped[bool] = mapped_column(
        default=True,
        server_default=text("true"),
    )
    updated_by: Mapped[str] = mapped_column(String(100))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.clock_timestamp(),
    )


class SystemSetting(Base):
    __tablename__ = "system_settings"

    __table_args__ = (
        CheckConstraint(
            "id = 1",
            name="ck_system_settings_singleton",
        ),
        CheckConstraint(
            "agent_recent_minutes BETWEEN 1 AND 60",
            name="ck_system_settings_recent_minutes",
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
        autoincrement=False,
    )

    agent_recent_minutes: Mapped[int] = mapped_column(
        default=5,
        server_default=text("5"),
    )

    updated_by: Mapped[str] = mapped_column(String(100))

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.clock_timestamp(),
    )
