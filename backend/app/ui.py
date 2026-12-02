from threading import Lock
from fastapi.responses import JSONResponse
from app.ai.config import OLLAMA_MODEL
from app.ai.service import explain_alert
from app.ai.context import ContextError
from app.database import SessionLocal
from app.rule_catalog import ALL_RULES, RULES_BY_ID
from app.risk_score import alert_risk, risk_score_expression
from app.audit import write_audit as audit_report
from app.reports import MAX_REPORT_ROWS, alerts_csv, lab_runs_csv, csv_download
from app.rule_settings import (
    DEFAULT_RULE_PARAMETERS,
    get_rule_states,
    set_rule_enabled,
    get_rule_parameters,
    set_rule_parameters,
)
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from uuid import UUID
from fastapi.templating import Jinja2Templates
from collections import deque
from datetime import datetime, timedelta, timezone
from math import ceil
from time import monotonic
from typing import Annotated, Literal
from urllib.parse import parse_qs, urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.database import get_db
from app.audit import AUDIT_ACTIONS, append_audit, write_audit
from app.models import AuditLog
from app.dashboard import build_dashboard
from app.system_settings import (
    get_agent_recent_minutes,
    set_agent_recent_minutes,
)
from app.system_health import (
    read_system_health,
    probe_ollama,
)
from app.version import APP_VERSION
from app.mitre_catalog import (
    ATTACK_VERSION,
    ATTACK_REVIEW_DATE,
    ATTACK_VERSION_SOURCE,
    TACTICS,
    TECHNIQUES,
    build_attack_coverage,
)

from app.ai.config import (
    OLLAMA_TIMEOUT,
    OLLAMA_CONTEXT,
    OLLAMA_MAX_TOKENS,
)
from pydantic import ValidationError
from app.schemas import ServerCreate, AgentCreate
from app.routes import commit as commit_source_db
from app.agent_management import (
    register_server,
    register_agent,
    set_agent_state,
    rotate_agent_token,
    get_agent_for_update,
)

from app.models import Agent, Alert, AlertStatusHistory, Event, Server, LabRun
from app.external_lab import (
    list_external_runs,
    save_external_run,
)
from app.lab_runner import SCENARIOS, save_scenario_run

router = APIRouter(prefix="/ui", include_in_schema=False)
COOKIE = "__Host-siem-session"
SESSION_TTL = 3600
LOGIN_WINDOW = 60
LOGIN_LIMIT = 8
ALERTS_PAGE_SIZE = 20
CLOSURE_NOTE_LIMIT = 500
AlertStatusFilter = Literal["new", "in_progress", "closed"]
AlertSearch = Annotated[str, Query(max_length=255)]
AlertPriorityFilter = Literal["", "critical", "high", "medium", "low", "info", "unknown"]
AlertKindFilter = Literal["", "synthetic", "collected"]
AlertPeriodFilter = Literal["", "1h", "24h", "7d", "30d"]
STATUS_TRANSITIONS = {"new": "in_progress", "in_progress": "closed"}
login_attempts: deque[float] = deque()
sessions: dict[str, float] = {}


def settings() -> tuple[str, bytes, bytes]:
    origin = os.getenv("SIEM_UI_ORIGIN", "")
    try:
        salt_hex, digest_hex = os.getenv("SIEM_UI_PASSWORD_HASH", "").split(":")
        salt, digest = bytes.fromhex(salt_hex), bytes.fromhex(digest_hex)
        if origin.startswith("https://") and len(salt) == 16 and len(digest) == 32:
            return origin, salt, digest
    except ValueError:
        pass
    raise HTTPException(503, "Вход в интерфейс ещё не настроен")


def require_origin(request: Request, origin: str) -> None:
    if request.headers.get("origin") != origin:
        raise HTTPException(403, "Запрос отклонён")


def page(title: str, content: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        f"""<!doctype html>
<html lang="ru">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · Educational SIEM</title>
<style>
  body {{ background:#101923; color:#e9eff4; font:16px system-ui; margin:0; }}
  main {{ max-width:32rem; margin:10vh auto; padding:1.5rem;
          border:1px solid #31404d; border-radius:12px; background:#17232e; }}
  input, button {{ display:block; box-sizing:border-box; margin-top:0.75rem;
                   padding:0.65rem; font:inherit; }}
  input {{ width:100%; }}
  main:has(.metrics) {{ max-width:62rem; }}
  .metrics {{ display:grid; gap:1rem; margin:1.5rem 0;
              grid-template-columns:repeat(auto-fit,minmax(12rem,1fr)); }}
  .metric {{ margin:0; padding:1rem; border:1px solid #31404d;
             border-radius:12px; background:#101923; }}
  .metric dt {{ color:#aebdca; }}
  .metric dd {{ margin:0.4rem 0 0; font-size:2rem;
                font-weight:650; font-variant-numeric:tabular-nums; }}
  button {{ background:#36c6d0; color:#101923; border:0; border-radius:6px; }}
</style>
<main><p>Educational SIEM</p><h1>{title}</h1>{content}</main>
</html>""",
        status_code=status,
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": (
                "default-src 'none'; style-src 'unsafe-inline'; "
                "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
            ),
        },
    )


def login_page(failed: bool = False) -> HTMLResponse:
    return HTMLResponse(
        content=templates.env.get_template("login.html").render(
            failed=failed,
        ),
        status_code=401 if failed else 200,
        headers={'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; style-src 'self'"},
    )

templates = Jinja2Templates(directory=Path(__file__).resolve().parent / "templates")


@router.get("")
def overview(request: Request, db: Session = Depends(get_db)):
    settings()
    token = request.cookies.get(COOKIE, "")
    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=24)
    events = (
        select(func.count())
        .select_from(Event)
        .where(Event.received_at >= since, Event.received_at < now)
        .scalar_subquery()
    )
    alerts = (
        select(func.count())
        .select_from(Alert)
        .where(Alert.created_at >= since, Alert.created_at < now)
        .scalar_subquery()
    )
    event_count, alert_count = db.execute(select(events, alerts)).one()
    status_counts = {
        status: count
        for status, count in db.execute(
            select(Alert.status, func.count()).group_by(Alert.status)
        )
    }
    return templates.TemplateResponse(
        request=request,
        name="overview.html",
        context={
            "active_page": "overview",
            "event_count": event_count,
            "alert_count": alert_count,
            "status_counts": status_counts,
            "dashboard": build_dashboard(db, since, now),
        },
        headers={"Cache-Control": "no-store"},
    )


def alert_list_query(
    status: AlertStatusFilter | None,
    page: int,
    search: str = "",
    priority: str = "",
    kind: str = "",
    period: str = "",
    risk: str = "",
    sort: str = "newest",
) -> str:
    params = {}

    if status is not None:
        params["status"] = status

    if page > 1:
        params["page"] = page

    if search:
        params["q"] = search

    if priority:
        params["priority"] = priority

    if kind:
        params["kind"] = kind

    if period:
        params["period"] = period

    if risk:
        params["risk"] = risk

    if sort != "newest":
        params["sort"] = sort

    return f"?{urlencode(params)}" if params else ""


@router.get("/alerts")
def alerts_page(
    request: Request,
    db: Session = Depends(get_db),
    status: AlertStatusFilter | None = None,
    page: Annotated[int, Query(ge=1)] = 1,
    q: AlertSearch = "",
    priority: AlertPriorityFilter = "",
    kind: AlertKindFilter = "",
    period: AlertPeriodFilter = "",
    risk: Literal["", "low", "medium", "high", "critical", "unknown"] = "",
    sort: Literal["newest", "risk"] = "newest",
    export: Literal["", "csv"] = "",
):
    settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    search = q.strip()

    rules = {
        rule.id: rule
        for rule in ALL_RULES
    }

    conditions = []

    score = risk_score_expression(
        Alert.rule_id, Alert.event_count
    )

    known = Alert.rule_id.in_(list(rules))

    risk_ranges = {
        "low": (0, 29),
        "medium": (30, 59),
        "high": (60, 79),
        "critical": (80, 100),
    }

    if risk == "unknown":
        conditions.append(~known)
    elif risk:
        conditions.extend([
            known,
            score.between(*risk_ranges[risk]),
        ])

    if search:
        term = search.casefold()

        matching_rules = [
            rule.id
            for rule in ALL_RULES
            if term in rule.title.casefold()
            or term == rule.severity.casefold()
        ]

        search_conditions = [
            Alert.rule_id.icontains(search, autoescape=True),
            Alert.subject_key.icontains(search, autoescape=True),
            Alert.src_ip.icontains(search, autoescape=True),
            Server.hostname.icontains(search, autoescape=True),
        ]

        if matching_rules:
            search_conditions.append(
                Alert.rule_id.in_(matching_rules)
            )

        conditions.append(or_(*search_conditions))

    if priority == "unknown":
        conditions.append(
            ~Alert.rule_id.in_(list(rules))
        )
    elif priority:
        rule_ids = [
            rule.id for rule in ALL_RULES
            if rule.severity == priority
        ]

        conditions.append(
            Alert.rule_id.in_(rule_ids)
        )

    if kind:
        conditions.append(
            Alert.synthetic.is_(kind == "synthetic")
        )

    periods = {
        "1h": timedelta(hours=1),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
        "30d": timedelta(days=30),
    }

    if period:
        now = datetime.now(timezone.utc)

        conditions.extend([
            Alert.created_at >= now - periods[period],
            Alert.created_at < now,
        ])

    def query_for(target_status, target_page, text=search):
        return alert_list_query(
            target_status,
            target_page,
            text,
            priority,
            kind,
            period,
            risk,
            sort,
        )

    if export == "csv":
        statement = (
            select(Alert, Server.hostname)
            .outerjoin(Server, Server.id == Alert.server_id)
            .where(*conditions)
        )
        if status is not None:
            statement = statement.where(Alert.status == status)
        if sort == "risk":
            statement = statement.order_by(score.desc())

        rows = db.execute(
            statement.order_by(
                Alert.created_at.desc(), Alert.id.desc()
            ).limit(MAX_REPORT_ROWS + 1)
        ).all()

        if len(rows) > MAX_REPORT_ROWS:
            raise HTTPException(413, "Уточните фильтры отчёта")

        response = csv_download(alerts_csv(rows), "alerts")
        audit_report(
            action="report.alerts",
            details={"row_count": len(rows), "report_format": "csv"},
        )
        return response

    status_statement = (
        select(Alert.status, func.count())
        .select_from(Alert)
        .outerjoin(Server, Server.id == Alert.server_id)
        .where(*conditions)
        .group_by(Alert.status)
    )

    status_counts = dict(
        db.execute(status_statement).all()
    )

    total_all = sum(status_counts.values())

    total = (
        status_counts.get(status, 0)
        if status is not None
        else total_all
    )

    total_pages = max(
        1,
        (total + ALERTS_PAGE_SIZE - 1) // ALERTS_PAGE_SIZE,
    )

    if page > total_pages:
        return RedirectResponse(
            f"/ui/alerts{query_for(status, total_pages)}",
            status_code=303,
        )

    statement = (
        select(Alert)
        .outerjoin(Server, Server.id == Alert.server_id)
        .where(*conditions)
    )

    if sort == "risk":
        statement = statement.order_by(score.desc())

    statement = statement.order_by(
        Alert.created_at.desc(),
        Alert.id.desc(),
    )

    if status is not None:
        statement = statement.where(Alert.status == status)

    offset = (page - 1) * ALERTS_PAGE_SIZE

    alerts = []

    if offset <= 2**63 - 1:
        alerts = db.scalars(
            statement.offset(offset).limit(ALERTS_PAGE_SIZE + 1)
        ).all()

    if page > 1 and not alerts:
        return RedirectResponse(
            f"/ui/alerts{query_for(status, page - 1)}",
            status_code=303,
        )

    displayed = alerts[:ALERTS_PAGE_SIZE]

    server_ids = {
        alert.server_id
        for alert in displayed
    }

    server_names = {}

    if server_ids:
        server_names = dict(
            db.execute(
                select(Server.id, Server.hostname)
                .where(Server.id.in_(server_ids))
            ).all()
        )

    return templates.TemplateResponse(
        request=request,
        name="alerts.html",
        context={
            "active_page": "alerts",
            "alerts": displayed,
            "rules": rules,
            "risk_scores": {
                alert.id: alert_risk(alert)
                for alert in displayed
            },
            "risk_filter": risk,
            "sort_filter": sort,
            "server_names": server_names,
            "selected_status": status,
            "status_counts": status_counts,
            "total_all": total_all,
            "total": total,
            "total_pages": total_pages,
            "page_number": page,
            "start_row": offset + 1 if displayed else 0,
            "end_row": offset + len(displayed),
            "filter_query": query_for(status, page),
            "has_next_page": len(alerts) > ALERTS_PAGE_SIZE,
            "search": search,
            "priority_filter": priority,
            "kind_filter": kind,
            "period_filter": period,
            "status_queries": {
                value: query_for(value, 1)
                for value in (None, "new", "in_progress", "closed")
            },
            "clear_search_query": query_for(status, 1, ""),
            "previous_query": query_for(status, page - 1),
            "next_query": query_for(status, page + 1),
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/login")
def login_form():
    settings()
    return login_page()


@router.post("/login")
async def login(request: Request):
    origin, salt, expected = settings()
    require_origin(request, origin)
    if request.headers.get("content-type", "").split(";", 1)[0] != (
        "application/x-www-form-urlencoded"
    ):
        raise HTTPException(415)
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 4096:
            raise HTTPException(413)
        body.extend(chunk)
    try:
        fields = parse_qs(body.decode("utf-8"), max_num_fields=4)
        password = fields.get("password", [""])[0].encode("utf-8")
    except ValueError:
        raise HTTPException(400) from None
    if not 1 <= len(password) <= 1024:
        return login_page(failed=True)
    now = monotonic()
    while login_attempts and now - login_attempts[0] >= LOGIN_WINDOW:
        login_attempts.popleft()
    if len(login_attempts) >= LOGIN_LIMIT:
        retry_after = ceil(LOGIN_WINDOW - (now - login_attempts[0]))
        raise HTTPException(
            429, "Слишком много попыток входа. Попробуйте позже.",
            headers={"Retry-After": str(retry_after)},
        )
    login_attempts.append(now)

    digest = await run_in_threadpool(
        hashlib.scrypt, password, salt=salt, n=16384, r=8, p=1, dklen=32
    )
    if not secrets.compare_digest(digest, expected):
        await run_in_threadpool(
            write_audit,
            action="auth.login",
            actor="anonymous",
            outcome="denied",
            details={"reason": "invalid_credentials"},
        )
        return login_page(failed=True)

    await run_in_threadpool(
        write_audit,
        action="auth.login",
    )

    now = monotonic()
    for token, expires_at in list(sessions.items()):
        if expires_at <= now:
            sessions.pop(token, None)
    sessions.pop(request.cookies.get(COOKIE, ""), None)
    token = secrets.token_urlsafe(32)
    sessions[token] = now + SESSION_TTL
    response = RedirectResponse("/ui", status_code=303)
    response.set_cookie(
        COOKIE, token, max_age=SESSION_TTL, path="/",
        secure=True, httponly=True, samesite="strict",
    )
    return response


@router.post("/logout")
def logout(request: Request):
    origin, _, _ = settings()
    require_origin(request, origin)
    token = request.cookies.get(COOKIE, "")
    expires_at = sessions.pop(token, 0)
    if expires_at > monotonic():
        write_audit(action="auth.logout")
    response = RedirectResponse("/ui/login", status_code=303)
    response.delete_cookie(
        COOKIE, path="/", secure=True, httponly=True, samesite="strict"
    )
    return response


def status_csrf_token(session_token: str) -> str:
    return hmac.digest(session_token.encode("utf-8"), b"incident-status", "sha256").hex()


def change_alert_status(
    db: Session,
    alert_id: UUID,
    previous_status: str,
    new_status: str,
    closure_note: str | None,
) -> None:
    alert = db.scalar(select(Alert).where(Alert.id == alert_id).with_for_update())
    if alert is None:
        raise HTTPException(404, "Оповещение не найдено")
    if alert.status != previous_status:
        raise HTTPException(409, "Статус уже изменился. Обновите карточку инцидента.")

    alert.status = new_status
    db.add(AlertStatusHistory(
        alert_id=alert_id,
        previous_status=previous_status,
        new_status=new_status,
        actor="operator",
        closure_note=closure_note,
    ))
    append_audit(
        db,
        action="incident.status",
        target_id=alert_id,
        details={
            "previous_status": previous_status,
            "new_status": new_status,
        },
    )
    db.commit()


@router.post("/alerts/{alert_id}/status")
async def incident_status(
    alert_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
    status: AlertStatusFilter | None = None,
    page: Annotated[int, Query(ge=1)] = 1,
    q: AlertSearch = "",
    from_lab: bool = False,
    priority: AlertPriorityFilter = "",
    kind: AlertKindFilter = "",
    period: AlertPeriodFilter = "",
    risk: Literal["", "low", "medium", "high", "critical", "unknown"] = "",
    sort: Literal["newest", "risk"] = "newest",
):
    origin, _, _ = settings()
    token = request.cookies.get(COOKIE, "")
    if sessions.get(token, 0) <= monotonic():
        raise HTTPException(401, "Войдите в интерфейс")
    require_origin(request, origin)
    if request.headers.get("content-type", "").split(";", 1)[0] != (
        "application/x-www-form-urlencoded"
    ):
        raise HTTPException(415)

    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 8192:
            raise HTTPException(413)
        body.extend(chunk)
    try:
        fields = parse_qs(body.decode("utf-8"), max_num_fields=4, strict_parsing=True)
    except ValueError:
        raise HTTPException(400, "Некорректная форма") from None

    csrf = fields.get("csrf_token", [""])[0]
    if not secrets.compare_digest(csrf.encode("utf-8"), status_csrf_token(token).encode("ascii")):
        raise HTTPException(403, "Запрос отклонён")
    previous_status = fields.get("previous_status", [""])[0]
    new_status = fields.get("new_status", [""])[0]
    if STATUS_TRANSITIONS.get(previous_status) != new_status:
        await run_in_threadpool(
            write_audit,
            action="incident.status",
            outcome="denied",
            target_id=alert_id,
            details={"reason": "invalid_transition"},
        )
        raise HTTPException(422, "Недопустимый переход статуса")

    closure_note = fields.get("closure_note", [""])[0].strip()
    if closure_note and new_status != "closed":
        raise HTTPException(422, "Заметку можно добавить при закрытии инцидента")
    if len(closure_note) > CLOSURE_NOTE_LIMIT or "\x00" in closure_note:
        raise HTTPException(422, "Заметка должна содержать не более 500 символов и не содержать нулевых байтов")

    await run_in_threadpool(
        change_alert_status, db, alert_id, previous_status, new_status, closure_note or None,
    )
    filter_query = "?from_lab=1" if from_lab else alert_list_query(status, page, q.strip(), priority, kind, period, risk, sort)
    return RedirectResponse(f"/ui/alerts/{alert_id}{filter_query}", status_code=303)


SENSITIVE_KEYS = (
    "password", "passwd", "secret", "token",
    "authorization", "cookie", "api_key", "private_key",
)


def redact_event_payload(value):
    if isinstance(value, dict):
        return {
            key: (
                "[СКРЫТО]"
                if any(part in str(key).lower() for part in SENSITIVE_KEYS)
                else redact_event_payload(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_event_payload(item) for item in value]
    return value


EVENTS_PAGE_SIZE = 50
EventSeverityFilter = Literal["", "debug", "info", "warning", "error", "critical"]
EventSourceFilter = Annotated[str, Query(max_length=100)]
EventMessageFilter = Annotated[str, Query(max_length=255)]
EventServerFilter = Annotated[str, Query(max_length=255)]
EventPeriodFilter = Literal["", "1h", "24h", "7d", "30d"]


def event_list_query(
    source: str = "",
    severity: EventSeverityFilter | None = None,
    q: str = "",
    server: str = "",
    period: str = "",
    page: int = 1,
) -> str:
    params = {}

    if source:
        params["source"] = source
    if severity:
        params["severity"] = severity
    if q:
        params["q"] = q
    if server:
        params["server"] = server
    if period:
        params["period"] = period
    if page > 1:
        params["page"] = page

    return f"?{urlencode(params)}" if params else ""


@router.get("/lab")
def lab_page(
    request: Request,
    db: Session = Depends(get_db),
    q: Annotated[str, Query(max_length=255)] = "",
    status: Annotated[str, Query(max_length=32)] = "",
    rule: Annotated[str, Query(max_length=255)] = "",
    page: Annotated[int, Query(ge=1)] = 1,
):
    settings()
    token = request.cookies.get(COOKIE, "")
    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    q = q.strip()
    status = status.strip()
    rule = rule.strip()

    statuses = {
        "new": "Новое",
        "in_progress": "В работе",
        "closed": "Закрыто",
    }

    if status and status not in statuses:
        raise HTTPException(422, "Неизвестный статус")

    catalog = {item.id: item for item in ALL_RULES}

    synthetic = Alert.synthetic.is_(True)

    rows = db.execute(
        select(
            Alert.rule_id,
            Alert.status,
            func.count(),
        )
        .where(synthetic)
        .group_by(Alert.rule_id, Alert.status)
    ).all()

    stats = {
        "total": 0,
        "new": 0,
        "in_progress": 0,
        "closed": 0,
    }
    by_rule = {}

    for rule_id, alert_status, count in rows:
        stats["total"] += count
        if alert_status in statuses:
            stats[alert_status] += count
        by_rule[rule_id] = (
            by_rule.get(rule_id, 0) + count
        )

    scenario_ids = set(by_rule)

    if "ssh_failed_login_v1" in catalog:
        scenario_ids.add("ssh_failed_login_v1")

    def lab_url(
        target_page=1,
        target_status=status,
        target_rule=rule,
        target_q=q,
    ):
        params = {}
        if target_q:
            params["q"] = target_q
        if target_status:
            params["status"] = target_status
        if target_rule:
            params["rule"] = target_rule
        if target_page > 1:
            params["page"] = target_page
        return "/ui/lab" + (
            "?" + urlencode(params) if params else ""
        )

    scenarios = []

    for rule_id in sorted(scenario_ids):
        item = catalog.get(rule_id)
        scenarios.append({
            "id": rule_id,
            "title": item.title if item else rule_id,
            "source": item.source if item else None,
            "description": (
                item.description if item else None
            ),
            "severity": item.severity if item else None,
            "count": by_rule.get(rule_id, 0),
            "url": lab_url(
                target_status="",
                target_rule=rule_id,
                target_q="",
            ),
        })

    conditions = [synthetic]

    if status:
        conditions.append(Alert.status == status)

    if rule:
        conditions.append(Alert.rule_id == rule)

    if q:
        matching = [
            item.id for item in ALL_RULES
            if q.casefold() in item.title.casefold()
        ]
        conditions.append(or_(
            Alert.rule_id.icontains(q, autoescape=True),
            Alert.subject_key.icontains(q, autoescape=True),
            Alert.rule_id.in_(matching),
        ))

    matched = db.scalar(
        select(func.count())
        .select_from(Alert)
        .where(*conditions)
    ) or 0

    page_count = max(
        1,
        (matched + ALERTS_PAGE_SIZE - 1)
        // ALERTS_PAGE_SIZE,
    )

    page = min(page, page_count)
    offset = (page - 1) * ALERTS_PAGE_SIZE

    alerts = db.scalars(
        select(Alert)
        .where(*conditions)
        .order_by(
            Alert.created_at.desc(),
            Alert.id.desc(),
        )
        .offset(offset)
        .limit(ALERTS_PAGE_SIZE)
    ).all()

    return templates.TemplateResponse(
        request=request,
        name="lab.html",
        context={
            "active_page": "lab",
            "alerts": alerts,
            "page_size": ALERTS_PAGE_SIZE,
            "statuses": statuses,
            "stats": stats,
            "scenarios": scenarios,
            "experiment_scenarios": list(SCENARIOS.values()),
            "lab_csrf": lab_run_csrf(token),
            "recent_runs": db.scalars(
                select(LabRun)
                .order_by(LabRun.created_at.desc(), LabRun.id.desc())
                .limit(10)
            ).all(),
            "catalog": catalog,
            "q": q,
            "status_filter": status,
            "rule_filter": rule,
            "matched": matched,
            "page": page,
            "page_count": page_count,
            "first_item": offset + 1 if matched else 0,
            "last_item": offset + len(alerts),
            "status_links": {
                key: lab_url(target_status=key)
                for key in ("", *statuses)
            },
            "prev_url": (
                lab_url(page - 1) if page > 1 else None
            ),
            "next_url": (
                lab_url(page + 1)
                if page < page_count else None
            ),
        },
        headers={"Cache-Control": "no-store"},
    )



LAB_RUNS_PAGE_SIZE = 20


def lab_run_csrf(session_token: str) -> str:
    return hmac.digest(
        session_token.encode("utf-8"),
        b"lab-run",
        "sha256",
    ).hex()


def commit_lab_run(db: Session, scenario_id: str) -> UUID:
    try:
        run = save_scenario_run(db, scenario_id)
        run_id = run.id
        append_audit(
            db,
            action="lab.run",
            target_id=run.id,
            details={
                "scenario_id": run.scenario_id,
                "rule_id": run.rule_id,
                "passed": run.passed,
            },
        )
        db.commit()
        return run_id
    except Exception:
        db.rollback()
        raise


@router.post("/lab/run")
async def lab_run_submit(
    request: Request,
    db: Session = Depends(get_db),
):
    origin, _, _ = settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    require_origin(request, origin)

    content_type = request.headers.get(
        "content-type", ""
    ).split(";", 1)[0].strip().lower()

    if content_type != "application/x-www-form-urlencoded":
        raise HTTPException(415)

    body = bytearray()

    async for chunk in request.stream():
        if len(body) + len(chunk) > 1024:
            raise HTTPException(413)
        body.extend(chunk)

    try:
        fields = parse_qs(
            body.decode("utf-8"),
            max_num_fields=2,
            keep_blank_values=True,
            strict_parsing=True,
        )
    except ValueError:
        raise HTTPException(400) from None

    if (
        set(fields) != {"scenario_id", "csrf_token"}
        or any(len(values) != 1 for values in fields.values())
    ):
        raise HTTPException(400)

    if not hmac.compare_digest(
        fields["csrf_token"][0].encode("utf-8"),
        lab_run_csrf(token).encode("ascii"),
    ):
        raise HTTPException(403, "Запрос отклонён")

    scenario_id = fields["scenario_id"][0]

    if scenario_id not in SCENARIOS:
        await run_in_threadpool(
            write_audit,
            action="lab.run",
            outcome="denied",
            details={"reason": "unknown_scenario"},
        )
        raise HTTPException(422, "Неизвестный сценарий")

    run_id = await run_in_threadpool(
        commit_lab_run, db, scenario_id
    )

    return RedirectResponse(
        f"/ui/lab/runs/{run_id}",
        status_code=303,
        headers={"Cache-Control": "no-store"},
    )


def external_lab_csrf(token: str) -> str:
    return hmac.digest(
        token.encode("utf-8"),
        b"external-lab-check",
        "sha256",
    ).hex()


@router.get("/lab/external")
def external_lab_page(
    request: Request,
    db: Session = Depends(get_db),
    page: Annotated[int, Query(ge=1)] = 1,
):
    settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    result = list_external_runs(db, page=page)

    return templates.TemplateResponse(
        request=request,
        name="lab_external.html",
        context={
            "active_page": "lab",
            "csrf_token": external_lab_csrf(token),
            **result,
        },
        headers={"Cache-Control": "no-store"},
    )


def commit_external_lab(db, agent_id, run_id, scenario_id):
    try:
        run = save_external_run(
            db,
            agent_id,
            run_id,
            scenario_id,
            actor="operator",
        )

        result_id = run.id

        append_audit(
            db,
            action="lab.run",
            target_id=run.id,
            details={
                "scenario_id": run.scenario_id,
                "rule_id": run.rule_id,
                "passed": run.passed,
            },
        )

        db.commit()

        return result_id

    except Exception:
        db.rollback()
        raise


@router.post("/lab/external/check")
async def external_lab_submit(
    request: Request,
    db: Session = Depends(get_db),
):
    origin, _, _ = settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    require_origin(request, origin)

    content_type = request.headers.get(
        "content-type", ""
    ).split(";", 1)[0].strip().lower()

    if content_type != "application/x-www-form-urlencoded":
        raise HTTPException(415)

    body = bytearray()

    async for chunk in request.stream():
        if len(body) + len(chunk) > 2048:
            raise HTTPException(413)

        body.extend(chunk)

    try:
        fields = parse_qs(
            body.decode("utf-8"),
            max_num_fields=4,
            keep_blank_values=True,
            strict_parsing=True,
        )
    except ValueError:
        raise HTTPException(400) from None

    if (
        set(fields) != {
            "agent_id",
            "run_id",
            "scenario_id",
            "csrf_token",
        }
        or any(len(values) != 1 for values in fields.values())
    ):
        raise HTTPException(400)

    if not hmac.compare_digest(
        fields["csrf_token"][0].encode("utf-8"),
        external_lab_csrf(token).encode("ascii"),
    ):
        raise HTTPException(403, "Запрос отклонён")

    try:
        agent_id = UUID(fields["agent_id"][0])
        run_id = UUID(fields["run_id"][0])
    except ValueError:
        raise HTTPException(422, "Некорректный идентификатор") from None

    scenario_id = fields["scenario_id"][0]

    try:
        result_id = await run_in_threadpool(
            commit_external_lab,
            db,
            agent_id,
            run_id,
            scenario_id,
        )

    except ValueError:
        await run_in_threadpool(
            write_audit,
            action="lab.run",
            outcome="denied",
            details={"reason": "invalid_external_run"},
        )

        raise HTTPException(
            422,
            "Эксперимент не найден или набор событий неполный",
        ) from None

    return RedirectResponse(
        f"/ui/lab/runs/{result_id}",
        status_code=303,
        headers={"Cache-Control": "no-store"},
    )


@router.get("/lab/runs")
def lab_run_history(
    request: Request,
    db: Session = Depends(get_db),
    page: Annotated[int, Query(ge=1)] = 1,
    export: Literal["", "csv"] = "",
):
    settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    if export == "csv":
        runs = db.scalars(
            select(LabRun)
            .order_by(LabRun.created_at.desc(), LabRun.id.desc())
            .limit(MAX_REPORT_ROWS + 1)
        ).all()
        if len(runs) > MAX_REPORT_ROWS:
            raise HTTPException(413, "Превышен лимит экспорта")

        response = csv_download(lab_runs_csv(runs), "lab-runs")
        audit_report(
            action="report.lab",
            details={"row_count": len(runs), "report_format": "csv"},
        )
        return response

    total = db.scalar(
        select(func.count()).select_from(LabRun)
    ) or 0

    page_count = max(
        1, (total + LAB_RUNS_PAGE_SIZE - 1) // LAB_RUNS_PAGE_SIZE
    )

    page = min(page, page_count)

    runs = db.scalars(
        select(LabRun)
        .order_by(LabRun.created_at.desc(), LabRun.id.desc())
        .offset((page - 1) * LAB_RUNS_PAGE_SIZE)
        .limit(LAB_RUNS_PAGE_SIZE)
    ).all()

    return templates.TemplateResponse(
        request=request,
        name="lab_runs.html",
        context={
            "active_page": "lab",
            "runs": runs,
            "total": total,
            "page": page,
            "page_count": page_count,
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/lab/runs/{run_id}")
def lab_run_detail(
    run_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
):
    settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    run = db.get(LabRun, run_id)

    if run is None:
        raise HTTPException(404, "Эксперимент не найден")

    return templates.TemplateResponse(
        request=request,
        name="lab_run.html",
        context={
            "active_page": "lab",
            "run": run,
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/rules")
def rules_page(
    request: Request,
    db: Session = Depends(get_db),
    q: Annotated[str, Query(max_length=255)] = "",
    priority: Annotated[str, Query(max_length=32)] = "",
    method: Annotated[str, Query(max_length=32)] = "",
    source: Annotated[str, Query(max_length=255)] = "",
    state: Annotated[str, Query(max_length=16)] = "",
):
    settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    if state not in {"", "enabled", "disabled"}:
        raise HTTPException(422, "Неизвестное состояние правила")

    rule_states = get_rule_states(db)

    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=24)

    rule_ids = [
        rule.id for rule in ALL_RULES
    ]

    rows = db.execute(
        select(
            Alert.rule_id,
            func.count().label("total"),
            func.count().filter(
                Alert.created_at >= since,
                Alert.created_at < now,
            ).label("alerts_24h"),
            func.max(Alert.created_at).label("last_alert_at"),
        )
        .where(Alert.rule_id.in_(rule_ids))
        .group_by(Alert.rule_id)
    ).mappings().all()

    rule_stats = {
        row["rule_id"]: dict(row)
        for row in rows
    }

    for rule in ALL_RULES:
        rule_stats.setdefault(rule.id, {
            "total": 0,
            "alerts_24h": 0,
            "last_alert_at": None,
        })

    search = q.strip()
    term = search.casefold()

    priority = priority.strip()
    method = method.strip()
    source = source.strip()

    filtered = []

    for rule in ALL_RULES:
        if state == "enabled" and not rule_states[rule.id]:
            continue

        if state == "disabled" and rule_states[rule.id]:
            continue

        if priority and rule.severity != priority:
            continue

        if method and rule.method != method:
            continue

        if source and rule.source != source:
            continue

        searchable = (
            rule.id,
            rule.title,
            rule.description,
            rule.source,
            rule.method,
            str(rule.event_id or ""),
        )

        if term and not any(
            term in value.casefold()
            for value in searchable
        ):
            continue

        filtered.append(rule)

    summary = {
        "total": len(ALL_RULES),

        "triggered": sum(
            rule_stats[rule.id]["total"] > 0
            for rule in ALL_RULES
        ),

        "high_priority": sum(
            rule.severity in ("high", "critical")
            for rule in ALL_RULES
        ),

        "alerts_24h": sum(
            rule_stats[rule.id]["alerts_24h"]
            for rule in ALL_RULES
        ),
    }

    return templates.TemplateResponse(
        request=request,
        name="rules.html",
        context={
            "active_page": "rules",
            "rule_states": rule_states,
            "rule_parameters": {
                rule_id: get_rule_parameters(db, rule_id)
                for rule_id in DEFAULT_RULE_PARAMETERS
            },
            "rule_parameter_defaults": DEFAULT_RULE_PARAMETERS,
            "parameter_csrf": rule_parameters_csrf(token),
            "enabled_count": sum(rule_states.values()),
            "disabled_count": len(rule_states) - sum(rule_states.values()),
            "rule_state_filter": state,
            "rule_csrf": rule_state_csrf(token),
            "rules": filtered,
            "rule_stats": rule_stats,
            "summary": summary,
            "search_filter": search,
            "priority_filter": priority,
            "method_filter": method,
            "source_filter": source,
            "priorities": sorted({
                rule.severity for rule in ALL_RULES
            }),
            "methods": sorted({
                rule.method for rule in ALL_RULES
            }),
            "sources": sorted({
                rule.source for rule in ALL_RULES
            }),
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/sources")
def sources_page(
    request: Request,
    db: Session = Depends(get_db),
    q: Annotated[str, Query(max_length=255)] = "",
    state: Literal[
        "", "recent", "stale", "disabled",
        "never", "future", "unregistered"
    ] = "",
):
    settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=24)
    recent_minutes = get_agent_recent_minutes(db)

    recent_since = now - timedelta(
        minutes=recent_minutes
    )

    event_stats = (
        select(
            Event.agent_id.label("agent_id"),
            func.count().label("events_24h"),
            func.max(Event.received_at).label("last_event_at"),
        )
        .where(
            Event.received_at >= since,
            Event.received_at < now,
        )
        .group_by(Event.agent_id)
        .subquery()
    )

    statement = (
        select(
            Server.id.label("server_id"),
            Server.hostname,
            Server.ip_address,
            Agent.id.label("agent_id"),
            Agent.name.label("agent_name"),
            Agent.version,
            Agent.is_active,
            Agent.last_seen_at,
            func.coalesce(
                event_stats.c.events_24h, 0
            ).label("events_24h"),
            event_stats.c.last_event_at,
        )
        .select_from(Server)
        .outerjoin(
            Agent, Agent.server_id == Server.id
        )
        .outerjoin(
            event_stats,
            event_stats.c.agent_id == Agent.id,
        )
        .order_by(
            Server.hostname,
            Agent.name,
            Agent.id,
        )
    )

    rows = [
        dict(row)
        for row in db.execute(statement).mappings()
    ]

    stats = {
        "servers": len({
            row["server_id"] for row in rows
        }),
        "agents": 0,
        "enabled": 0,
        "recent": 0,
        "stale": 0,
        "disabled": 0,
        "never": 0,
        "future": 0,
        "unregistered": 0,
    }

    for row in rows:
        last_seen = row["last_seen_at"]

        if row["agent_id"] is None:
            connection_state = "unregistered"

        else:
            stats["agents"] += 1

            if row["is_active"]:
                stats["enabled"] += 1

            if not row["is_active"]:
                connection_state = "disabled"

            elif last_seen is None:
                connection_state = "never"

            elif last_seen > now:
                connection_state = "future"

            elif last_seen >= recent_since:
                connection_state = "recent"

            else:
                connection_state = "stale"

        row["connection_state"] = connection_state
        stats[connection_state] += 1

    search = q.strip()
    term = search.casefold()

    filtered = []

    for row in rows:
        if state and row["connection_state"] != state:
            continue

        searchable = (
            row["hostname"],
            row["ip_address"] or "",
            row["agent_name"] or "",
        )

        if term and not any(
            term in value.casefold()
            for value in searchable
        ):
            continue

        filtered.append(row)

    return templates.TemplateResponse(
        request=request,
        name="sources.html",
        context={
            "active_page": "sources",
            "sources": filtered,
            "source_stats": stats,
            "recent_minutes": recent_minutes,
            "search_filter": search,
            "state_filter": state,
            "updated_at": now.isoformat(),
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/events")
def events_page(
    request: Request,
    db: Session = Depends(get_db),
    source: EventSourceFilter = "",
    severity: EventSeverityFilter | None = None,
    q: EventMessageFilter = "",
    server: EventServerFilter = "",
    period: EventPeriodFilter = "",
    page: Annotated[int, Query(ge=1)] = 1,
):
    settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse(
            "/ui/login", status_code=303
        )

    source = source.strip()
    q = q.strip()
    server = server.strip()

    conditions = []

    if source:
        conditions.append(
            Event.source.icontains(source, autoescape=True)
        )

    if severity:
        conditions.append(Event.severity == severity)

    if q:
        conditions.append(
            Event.message.icontains(q, autoescape=True)
        )

    if server:
        conditions.append(
            Server.hostname.icontains(server, autoescape=True)
        )

    periods = {
        "1h": timedelta(hours=1),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
        "30d": timedelta(days=30),
    }

    if period:
        now = datetime.now(timezone.utc)

        conditions.extend([
            Event.received_at >= now - periods[period],
            Event.received_at < now,
        ])

    count_statement = (
        select(func.count(Event.id))
        .select_from(Event)
        .outerjoin(Agent, Agent.id == Event.agent_id)
        .outerjoin(Server, Server.id == Agent.server_id)
        .where(*conditions)
    )

    total = db.scalar(count_statement) or 0
    total_pages = max(
        1,
        (total + EVENTS_PAGE_SIZE - 1) // EVENTS_PAGE_SIZE,
    )

    page = min(page, total_pages)
    offset = (page - 1) * EVENTS_PAGE_SIZE

    statement = (
        select(
            Event,
            Server.hostname,
            Agent.name,
        )
        .select_from(Event)
        .outerjoin(Agent, Agent.id == Event.agent_id)
        .outerjoin(Server, Server.id == Agent.server_id)
        .where(*conditions)
        .order_by(
            Event.received_at.desc(),
            Event.id.desc(),
        )
        .offset(offset)
        .limit(EVENTS_PAGE_SIZE)
    )

    events = db.execute(statement).all()

    def query_for(target_page):
        return event_list_query(
            source, severity, q, server, period, target_page
        )

    return templates.TemplateResponse(
        request=request,
        name="events.html",
        context={
            "active_page": "events",
            "events": events,
            "source_filter": source,
            "severity_filter": severity,
            "search_filter": q,
            "server_filter": server,
            "period_filter": period,
            "filter_query": query_for(page),
            "previous_query": query_for(max(1, page - 1)),
            "next_query": query_for(min(total_pages, page + 1)),
            "page_size": EVENTS_PAGE_SIZE,
            "page": page,
            "total": total,
            "total_pages": total_pages,
            "start_row": offset + 1 if total else 0,
            "end_row": min(offset + EVENTS_PAGE_SIZE, total),
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/events/{event_id}")
def event_page(
    event_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
    source: EventSourceFilter = "",
    severity: EventSeverityFilter | None = None,
    q: EventMessageFilter = "",
    server: EventServerFilter = "",
    period: EventPeriodFilter = "",
    page: Annotated[int, Query(ge=1)] = 1,
):
    settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    event = db.get(Event, event_id)

    if event is None:
        raise HTTPException(404, "Событие не найдено")

    event_origin = db.execute(
        select(
            Agent.name.label("agent_name"),
            Agent.version.label("agent_version"),
            Server.hostname,
            Server.ip_address,
        )
        .select_from(Agent)
        .outerjoin(Server, Server.id == Agent.server_id)
        .where(Agent.id == event.agent_id)
    ).mappings().one_or_none()

    return templates.TemplateResponse(
        request=request,
        name="event.html",
        context={
            "active_page": "events",
            "event": event,
            "event_origin": event_origin,
            "filter_query": event_list_query(
                source.strip(),
                severity,
                q.strip(),
                server.strip(),
                period,
                page,
            ),
            "payload_json": json.dumps(
                redact_event_payload(event.payload),
                ensure_ascii=False,
                indent=2,
            ),
        },
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": (
                "default-src 'none'; style-src 'self'; "
                "form-action 'self'; base-uri 'none'; "
                "frame-ancestors 'none'"
            ),
        },
    )


@router.get("/alerts/{alert_id}")
def incident_page(
    alert_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
    status: AlertStatusFilter | None = None,
    page: Annotated[int, Query(ge=1)] = 1,
    q: AlertSearch = "",
    from_lab: bool = False,
    priority: AlertPriorityFilter = "",
    kind: AlertKindFilter = "",
    period: AlertPeriodFilter = "",
    risk: Literal["", "low", "medium", "high", "critical", "unknown"] = "",
    sort: Literal["newest", "risk"] = "newest",
    view: Literal["", "print"] = "",
):
    settings()

    token = request.cookies.get(COOKIE, "")
    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Оповещение не найдено")

    return_to_lab = from_lab and alert.synthetic

    alert_server = db.get(Server, alert.server_id)

    detection_rule = next(
        (
            rule for rule in ALL_RULES
            if rule.id == alert.rule_id
        ),
        None,
    )

    evidence_ids = [
        UUID(str(value))
        for value in (alert.evidence_ids or [])[:100]
    ]

    events_by_id = {
        str(event.id): event
        for event in db.scalars(
            select(Event).where(Event.id.in_(evidence_ids))
        ).all()
    }

    evidence_hosts = {}

    agent_ids = {
        event.agent_id
        for event in events_by_id.values()
    }

    if agent_ids:
        evidence_hosts = dict(
            db.execute(
                select(Agent.id, Server.hostname)
                .select_from(Agent)
                .outerjoin(Server, Server.id == Agent.server_id)
                .where(Agent.id.in_(agent_ids))
            ).all()
        )

    evidence = []

    for evidence_id in evidence_ids:
        event = events_by_id.get(str(evidence_id))

        if event is None:
            evidence.append({
                "id": str(evidence_id),
                "event": None,
            })
            continue

        payload = event.payload if isinstance(event.payload, dict) else {}
        event_data = payload.get("event_data", {})
        if not isinstance(event_data, dict):
            event_data = {}

        evidence.append({
            "id": str(evidence_id),
            "event": event,
            "event_code": payload.get("event_id"),
            "computer": (
                payload.get("computer")
                or evidence_hosts.get(event.agent_id)
            ),
            "username": (
                event_data.get("TargetUserName")
                or payload.get("username")
            ),
            "ip_address": (
                event_data.get("IpAddress")
                or payload.get("src_ip")
            ),
            "raw_json": json.dumps(
                redact_event_payload(payload),
                indent=2,
                ensure_ascii=False,
                default=str,
            ),
        })

    evidence.sort(
        key=lambda item: (
            item["event"] is None,
            item["event"].occurred_at
            if item["event"] is not None
            else datetime.max.replace(tzinfo=timezone.utc),
            item["id"],
        )
    )

    available_evidence = sum(
        item["event"] is not None
        for item in evidence
    )

    response = templates.TemplateResponse(
        request=request,
        name="incident_report.html" if view == "print" else "incident.html",
        context={
            "active_page": "lab" if return_to_lab else "alerts",
            "return_to_lab": return_to_lab,
            "alert": alert,
            "risk_assessment": alert_risk(alert),
            "report_created_at": datetime.now(timezone.utc).isoformat(),
            "alert_server": alert_server,
            "detection_rule": detection_rule,
            "evidence": evidence,
            "available_evidence": available_evidence,
            "evidence_total": len(alert.evidence_ids or []),
            "filter_query": "?from_lab=1" if return_to_lab else alert_list_query(status, page, q.strip(), priority, kind, period, risk, sort),
            "next_status": STATUS_TRANSITIONS.get(alert.status),
            "closure_note_limit": CLOSURE_NOTE_LIMIT,
            "csrf_token": status_csrf_token(token),
            "ai_model": OLLAMA_MODEL,
            "ai_csrf_token": ai_csrf_token(token),
            "status_history": db.scalars(
                select(AlertStatusHistory)
                .where(AlertStatusHistory.alert_id == alert_id)
                .order_by(AlertStatusHistory.id.desc())
            ).all(),
        },
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": (
                "default-src 'none'; style-src 'self'; "
                "script-src 'self'; connect-src 'self'; "
                "form-action 'self'; base-uri 'none'; "
                "frame-ancestors 'none'"
            ),
        },
    )

    if view == "print":
        audit_report(
            action="report.incident",
            target_id=alert_id,
            details={"report_format": "print"},
        )
    return response


AI_GENERATION_LOCK = Lock()


def ai_csrf_token(session_token: str) -> str:
    return hmac.digest(
        session_token.encode("utf-8"),
        b"incident-ai-explain",
        "sha256",
    ).hex()


@router.post("/alerts/{alert_id}/explain")
def incident_explain(alert_id: UUID, request: Request):
    origin, _, _ = settings()

    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        raise HTTPException(
            401,
            "Войдите в интерфейс",
        )

    require_origin(request, origin)

    supplied_csrf = request.headers.get(
        "X-CSRF-Token", ""
    )

    if not secrets.compare_digest(
        supplied_csrf.encode("utf-8"),
        ai_csrf_token(token).encode("ascii"),
    ):
        raise HTTPException(
            403,
            "Запрос отклонён",
        )

    if not AI_GENERATION_LOCK.acquire(blocking=False):
        raise HTTPException(
            429,
            "Модель уже анализирует другой инцидент",
        )

    try:
        with SessionLocal() as db:
            if db.get(Alert, alert_id) is None:
                raise HTTPException(
                    404,
                    "Инцидент не найден",
                )

            try:
                result = explain_alert(db, alert_id)
            except ContextError:
                raise HTTPException(
                    422,
                    "Не удалось сформировать контекст",
                ) from None

        return JSONResponse(
            content=result,
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    finally:
        AI_GENERATION_LOCK.release()


AUDIT_PAGE_SIZE = 25

AUDIT_LABELS = {
    "report.alerts": "Экспорт оповещений",
    "report.lab": "Экспорт экспериментов",
    "report.incident": "Формирование отчёта об инциденте",
    "settings.monitoring": "Изменение настроек мониторинга",
    "server.register": "Регистрация сервера",
    "agent.register": "Регистрация агента",
    "agent.state": "Изменение состояния агента",
    "agent.token": "Выпуск токена агента",
    "rule.parameters": "Изменение параметров правила",
    "rule.state": "Изменение активности правила",
    "auth.login": "Вход в систему",
    "auth.logout": "Выход из системы",
    "incident.status": "Изменение статуса инцидента",
    "lab.run": "Запуск эксперимента",
}

AUDIT_OUTCOME_LABELS = {
    "success": "Успешно",
    "denied": "Отклонено",
    "error": "Ошибка",
}

AUDIT_PERIODS = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}


@router.get("/audit")
def audit_page(
    request: Request,
    db: Session = Depends(get_db),
    q: Annotated[str, Query(max_length=255)] = "",
    action: Annotated[str, Query(max_length=100)] = "",
    outcome: Annotated[str, Query(max_length=16)] = "",
    period: Annotated[str, Query(max_length=16)] = "",
    page: Annotated[int, Query(ge=1)] = 1,
):
    settings()

    token = request.cookies.get(COOKIE, "")
    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse(
            "/ui/login", status_code=303
        )

    if action and action not in AUDIT_ACTIONS:
        raise HTTPException(422, "Неизвестное действие")

    if outcome and outcome not in AUDIT_OUTCOME_LABELS:
        raise HTTPException(422, "Неизвестный результат")

    if period and period not in AUDIT_PERIODS:
        raise HTTPException(422, "Неизвестный период")

    q = q.strip()

    if "\x00" in q:
        raise HTTPException(422, "Некорректный запрос")

    stats = {
        "total": 0,
        "success": 0,
        "denied": 0,
        "error": 0,
    }

    groups = db.execute(
        select(AuditLog.outcome, func.count())
        .group_by(AuditLog.outcome)
    ).all()

    for item_outcome, count in groups:
        stats["total"] += count
        if item_outcome in AUDIT_OUTCOME_LABELS:
            stats[item_outcome] = count

    conditions = []

    if action:
        conditions.append(AuditLog.action == action)

    if outcome:
        conditions.append(AuditLog.outcome == outcome)

    if period:
        since = datetime.now(timezone.utc) - AUDIT_PERIODS[period]
        conditions.append(AuditLog.created_at >= since)

    if q:
        matching_actions = [
            key for key in AUDIT_ACTIONS
            if q.casefold() in
            AUDIT_LABELS.get(key, key).casefold()
        ]

        conditions.append(or_(
            AuditLog.actor.icontains(q, autoescape=True),
            AuditLog.action.icontains(q, autoescape=True),
            AuditLog.target_id.icontains(q, autoescape=True),
            AuditLog.details["scenario_id"].astext.icontains(
                q, autoescape=True
            ),
            AuditLog.details["rule_id"].astext.icontains(
                q, autoescape=True
            ),
            AuditLog.action.in_(matching_actions),
        ))

    matched = db.scalar(
        select(func.count())
        .select_from(AuditLog)
        .where(*conditions)
    ) or 0

    page_count = max(
        1, (matched + AUDIT_PAGE_SIZE - 1) // AUDIT_PAGE_SIZE
    )

    page = min(page, page_count)
    offset = (page - 1) * AUDIT_PAGE_SIZE

    items = db.scalars(
        select(AuditLog)
        .where(*conditions)
        .order_by(
            AuditLog.created_at.desc(),
            AuditLog.id.desc(),
        )
        .offset(offset)
        .limit(AUDIT_PAGE_SIZE)
    ).all()

    def audit_url(number):
        params = {
            key: value
            for key, value in {
                "q": q,
                "action": action,
                "outcome": outcome,
                "period": period,
            }.items()
            if value
        }

        if number > 1:
            params["page"] = number

        return "/ui/audit" + (
            "?" + urlencode(params) if params else ""
        )

    return templates.TemplateResponse(
        request=request,
        name="audit.html",
        context={
            "active_page": "audit",
            "items": items,
            "stats": stats,
            "actions": {
                key: AUDIT_LABELS.get(key, key)
                for key in AUDIT_ACTIONS
            },
            "outcomes": AUDIT_OUTCOME_LABELS,
            "q": q,
            "action_filter": action,
            "outcome_filter": outcome,
            "period_filter": period,
            "matched": matched,
            "first_item": offset + 1 if matched else 0,
            "last_item": offset + len(items),
            "page": page,
            "page_count": page_count,
            "prev_url": audit_url(page - 1) if page > 1 else None,
            "next_url": (
                audit_url(page + 1)
                if page < page_count else None
            ),
        },
        headers={"Cache-Control": "no-store"},
    )


def rule_state_csrf(token: str) -> str:
    return hmac.new(
        token.encode("utf-8"),
        b"rule-state",
        hashlib.sha256,
    ).hexdigest()


def commit_rule_state(
    db: Session,
    rule_id: str,
    enabled: bool,
) -> None:
    try:
        set_rule_enabled(db, rule_id, enabled)
        db.commit()
    except Exception:
        db.rollback()
        raise


@router.post("/rules/{rule_id}/state")
async def rule_state_submit(
    rule_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    origin, _, _ = settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        raise HTTPException(401, "Войдите в интерфейс")

    require_origin(request, origin)

    if rule_id not in RULES_BY_ID:
        raise HTTPException(404, "Правило не найдено")

    content_type = request.headers.get(
        "content-type", ""
    ).split(";", 1)[0].strip().lower()

    if content_type != "application/x-www-form-urlencoded":
        raise HTTPException(415)

    body = bytearray()

    async for chunk in request.stream():
        if len(body) + len(chunk) > 1024:
            raise HTTPException(413)
        body.extend(chunk)

    try:
        fields = parse_qs(
            body.decode("utf-8"),
            max_num_fields=2,
            keep_blank_values=True,
            strict_parsing=True,
        )
    except ValueError:
        raise HTTPException(400) from None

    if (
        set(fields) != {"enabled", "csrf_token"}
        or any(len(values) != 1 for values in fields.values())
    ):
        raise HTTPException(400)

    if not hmac.compare_digest(
        fields["csrf_token"][0].encode("utf-8"),
        rule_state_csrf(token).encode("ascii"),
    ):
        raise HTTPException(403, "Запрос отклонён")

    value = fields["enabled"][0]

    if value not in {"true", "false"}:
        raise HTTPException(422, "Некорректное состояние")

    await run_in_threadpool(
        commit_rule_state,
        db,
        rule_id,
        value == "true",
    )

    return RedirectResponse(
        "/ui/rules?" + urlencode({"q": rule_id}),
        status_code=303,
        headers={"Cache-Control": "no-store"},
    )


def rule_parameters_csrf(token: str) -> str:
    return hmac.new(
        token.encode("utf-8"),
        b"rule-parameters",
        hashlib.sha256,
    ).hexdigest()


def commit_rule_parameters(
    db: Session,
    rule_id: str,
    threshold: int | None,
    window_seconds: int | None,
):
    try:
        set_rule_parameters(
            db, rule_id, threshold, window_seconds
        )
        db.commit()

    except Exception:
        db.rollback()
        raise


@router.post("/rules/{rule_id}/parameters")
async def rule_parameters_submit(
    rule_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    origin, _, _ = settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        raise HTTPException(401, "Войдите в интерфейс")

    require_origin(request, origin)

    if rule_id not in RULES_BY_ID:
        raise HTTPException(404, "Правило не найдено")

    if rule_id not in DEFAULT_RULE_PARAMETERS:
        raise HTTPException(422, "Параметры правила фиксированы")

    content_type = request.headers.get(
        "content-type", ""
    ).split(";", 1)[0].strip().lower()

    if content_type != "application/x-www-form-urlencoded":
        raise HTTPException(415)

    body = bytearray()

    async for chunk in request.stream():
        if len(body) + len(chunk) > 1024:
            raise HTTPException(413)
        body.extend(chunk)

    try:
        fields = parse_qs(
            body.decode("utf-8"),
            max_num_fields=4,
            keep_blank_values=True,
            strict_parsing=True,
        )
    except ValueError:
        raise HTTPException(400) from None

    if (
        set(fields) != {
            "csrf_token", "threshold",
            "window_seconds", "operation",
        }
        or any(len(values) != 1 for values in fields.values())
    ):
        raise HTTPException(400)

    if not hmac.compare_digest(
        fields["csrf_token"][0].encode("utf-8"),
        rule_parameters_csrf(token).encode("ascii"),
    ):
        raise HTTPException(403, "Запрос отклонён")

    operation = fields["operation"][0]

    if operation == "reset":
        threshold = None
        window_seconds = None

    elif operation == "save":
        try:
            threshold = int(fields["threshold"][0])
            window_seconds = int(fields["window_seconds"][0])
        except ValueError:
            raise HTTPException(422, "Некорректные параметры") from None

        if (
            not 2 <= threshold <= 100
            or not 10 <= window_seconds <= 3600
        ):
            raise HTTPException(422, "Параметры вне допустимого диапазона")

    else:
        raise HTTPException(422, "Неизвестная операция")

    await run_in_threadpool(
        commit_rule_parameters,
        db,
        rule_id,
        threshold,
        window_seconds,
    )

    return RedirectResponse(
        "/ui/rules?" + urlencode({"q": rule_id}),
        status_code=303,
        headers={"Cache-Control": "no-store"},
    )


def source_form_csrf(token: str, purpose: str) -> str:
    return hmac.new(
        token.encode("utf-8"),
        ("source:" + purpose).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def source_token_revision(
    session_token: str,
    agent_id: UUID,
    token_hash: str | None,
) -> str:
    return source_form_csrf(
        session_token,
        f"revision:{agent_id}:{token_hash or 'none'}",
    )


async def read_source_form(
    request: Request,
    purpose: str,
    field_names: set[str],
):
    origin, _, _ = settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        raise HTTPException(401, "Войдите в интерфейс")

    require_origin(request, origin)

    content_type = request.headers.get(
        "content-type", ""
    ).split(";", 1)[0].strip().lower()

    if content_type != "application/x-www-form-urlencoded":
        raise HTTPException(415)

    body = bytearray()

    async for chunk in request.stream():
        if len(body) + len(chunk) > 8192:
            raise HTTPException(413)
        body.extend(chunk)

    expected = field_names | {"csrf_token"}

    try:
        fields = parse_qs(
            body.decode("utf-8"),
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=len(expected),
            errors="strict",
        )
    except ValueError:
        raise HTTPException(400) from None

    if (
        set(fields) != expected
        or any(len(values) != 1 for values in fields.values())
    ):
        raise HTTPException(400)

    if not hmac.compare_digest(
        fields["csrf_token"][0].encode("utf-8"),
        source_form_csrf(token, purpose).encode("ascii"),
    ):
        raise HTTPException(403, "Запрос отклонён")

    return token, {
        name: fields[name][0]
        for name in field_names
    }


def save_source_registration(db, factory, body):
    record = factory(db, body)
    record_id = record.id
    commit_source_db(db)
    return record_id


def save_source_state(db, agent_id, enabled):
    set_agent_state(db, agent_id, enabled)
    commit_source_db(db)


def issue_source_token(
    db,
    agent_id,
    session_token,
    revision,
):
    agent = get_agent_for_update(db, agent_id)

    expected = source_token_revision(
        session_token,
        agent_id,
        agent.token_hash,
    )

    if not hmac.compare_digest(
        revision.encode("utf-8"),
        expected.encode("ascii"),
    ):
        raise HTTPException(
            409,
            "Токен уже изменён. Откройте карточку агента заново.",
        )

    token = rotate_agent_token(db, agent_id)
    commit_source_db(db)

    return token


@router.get("/sources/manage")
def source_management_page(
    request: Request,
    server_id: UUID | None = None,
    db: Session = Depends(get_db),
):
    settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    servers = db.execute(
        select(Server.id, Server.hostname, Server.ip_address)
        .order_by(Server.hostname)
    ).all()

    return templates.TemplateResponse(
        request=request,
        name="source_management.html",
        context={
            "active_page": "sources",
            "servers": servers,
            "selected_server_id": server_id,
            "server_csrf": source_form_csrf(
                token, "register-server"
            ),
            "agent_csrf": source_form_csrf(
                token, "register-agent"
            ),
        },
        headers={"Cache-Control": "no-store"},
    )


def source_registration_error(
    request, message, status_code=422
):
    return templates.TemplateResponse(
        request=request,
        name="source_error.html",
        context={
            "active_page": "sources",
            "error_message": message,
        },
        status_code=status_code,
        headers={"Cache-Control": "no-store"},
    )


@router.post("/sources/servers")
async def source_server_submit(
    request: Request,
    db: Session = Depends(get_db),
):
    _, fields = await read_source_form(
        request,
        "register-server",
        {"hostname", "ip_address"},
    )

    try:
        body = ServerCreate(
            hostname=fields["hostname"],
            ip_address=fields["ip_address"].strip() or None,
        )
    except ValidationError:
        return source_registration_error(
            request, "Введите имя сервера и корректный IP-адрес без маски подсети."
        )

    try:
        server_id = await run_in_threadpool(
            save_source_registration,
            db,
            register_server,
            body,
        )
    except HTTPException as error:
        if error.status_code != 409:
            raise

        return source_registration_error(
            request,
            "Сервер с таким именем уже существует или возник конфликт данных.",
            409,
        )

    return RedirectResponse(
        f"/ui/sources/manage?server_id={server_id}",
        status_code=303,
    )


@router.post("/sources/agents")
async def source_agent_submit(
    request: Request,
    db: Session = Depends(get_db),
):
    _, fields = await read_source_form(
        request,
        "register-agent",
        {"server_id", "name", "version"},
    )

    try:
        body = AgentCreate(
            server_id=fields["server_id"],
            name=fields["name"],
            version=fields["version"].strip() or None,
        )
    except ValidationError:
        return source_registration_error(
            request, "Проверьте выбранный сервер, имя и версию агента."
        )

    try:
        agent_id = await run_in_threadpool(
            save_source_registration,
            db,
            register_agent,
            body,
        )
    except HTTPException as error:
        if error.status_code != 409:
            raise

        return source_registration_error(
            request,
            "Не удалось зарегистрировать агента. Проверьте выбранный сервер.",
            409,
        )

    return RedirectResponse(
        f"/ui/sources/agents/{agent_id}",
        status_code=303,
    )


@router.get("/sources/agents/{agent_id}")
def source_agent_page(
    agent_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
):
    settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    agent = db.get(Agent, agent_id)

    if agent is None:
        raise HTTPException(404, "Агент не найден")

    server = db.get(Server, agent.server_id)

    return templates.TemplateResponse(
        request=request,
        name="source_agent.html",
        context={
            "active_page": "sources",
            "agent": {
                "id": agent.id,
                "name": agent.name,
                "version": agent.version,
                "is_active": agent.is_active,
                "last_seen_at": agent.last_seen_at,
                "has_token": agent.token_hash is not None,
                "hostname": server.hostname,
                "ip_address": server.ip_address,
            },
            "state_csrf": source_form_csrf(
                token, f"state:{agent_id}"
            ),
            "token_csrf": source_form_csrf(
                token, f"token:{agent_id}"
            ),
            "revision": source_token_revision(
                token, agent_id, agent.token_hash
            ),
        },
        headers={"Cache-Control": "no-store"},
    )


@router.post("/sources/agents/{agent_id}/state")
async def source_state_submit(
    agent_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
):
    _, fields = await read_source_form(
        request,
        f"state:{agent_id}",
        {"enabled", "confirm"},
    )

    if (
        fields["enabled"] not in {"true", "false"}
        or fields["confirm"] != "yes"
    ):
        raise HTTPException(422, "Подтвердите действие")

    await run_in_threadpool(
        save_source_state,
        db,
        agent_id,
        fields["enabled"] == "true",
    )

    return RedirectResponse(
        f"/ui/sources/agents/{agent_id}",
        status_code=303,
        headers={"Cache-Control": "no-store"},
    )


@router.post("/sources/agents/{agent_id}/token")
async def source_token_submit(
    agent_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
):
    session_token, fields = await read_source_form(
        request,
        f"token:{agent_id}",
        {"confirm", "revision"},
    )

    if fields["confirm"] != "yes":
        raise HTTPException(422, "Подтвердите действие")

    token = await run_in_threadpool(
        issue_source_token,
        db,
        agent_id,
        session_token,
        fields["revision"],
    )

    return templates.TemplateResponse(
        request=request,
        name="source_token.html",
        context={
            "active_page": "sources",
            "agent_id": agent_id,
            "issued_token": token,
        },
        headers={
            "Cache-Control": "no-store, private",
            "Referrer-Policy": "no-referrer",
        },
    )


@router.get("/settings")
def system_settings_page(
    request: Request,
    db: Session = Depends(get_db),
    probe: Literal["", "1"] = "",
):
    settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    health = read_system_health(db)

    ai_status = (
        probe_ollama()
        if probe == "1"
        else {"state": "not_checked"}
    )

    return templates.TemplateResponse(
        request=request,
        name="settings.html",
        context={
            "active_page": "settings",
            "app_version": APP_VERSION,
            "health": health,
            "ai_status": ai_status,
            "ai_model": OLLAMA_MODEL,
            "ai_context": OLLAMA_CONTEXT,
            "ai_max_tokens": OLLAMA_MAX_TOKENS,
            "ai_timeout": OLLAMA_TIMEOUT,
            "admin_auth_configured": (
                len(os.getenv("SIEM_ADMIN_TOKEN", "")) >= 32
            ),
            "csrf_token": source_form_csrf(
                token, "system-monitoring"
            ),
            "checked_at": datetime.now(timezone.utc).isoformat(),
        },
        headers={"Cache-Control": "no-store"},
    )


def save_monitoring_settings(db, minutes):
    set_agent_recent_minutes(db, minutes)
    commit_source_db(db)


@router.post("/settings/monitoring")
async def monitoring_settings_submit(
    request: Request,
    db: Session = Depends(get_db),
):
    _, fields = await read_source_form(
        request,
        "system-monitoring",
        {"minutes"},
    )

    value = fields["minutes"]

    if (
        not value.isascii()
        or not value.isdigit()
        or len(value) > 2
        or not 1 <= int(value) <= 60
    ):
        raise HTTPException(
            422,
            "Интервал должен составлять от 1 до 60 минут",
        )

    await run_in_threadpool(
        save_monitoring_settings,
        db,
        int(value),
    )

    return RedirectResponse(
        "/ui/settings",
        status_code=303,
        headers={"Cache-Control": "no-store"},
    )


@router.get("/mitre")
def mitre_page(
    request: Request,
    db: Session = Depends(get_db),
    q: Annotated[str, Query(max_length=255)] = "",
    tactic: Annotated[str, Query(max_length=16)] = "",
    technique: Annotated[str, Query(max_length=16)] = "",
    state: Literal[
        "", "active", "disabled", "training", "unmapped"
    ] = "",
):
    settings()
    token = request.cookies.get(COOKIE, "")

    if sessions.get(token, 0) <= monotonic():
        return RedirectResponse("/ui/login", status_code=303)

    if tactic and tactic not in TACTICS:
        raise HTTPException(422, "Неизвестная тактика")

    if technique and technique not in TECHNIQUES:
        raise HTTPException(422, "Неизвестная техника")

    coverage = build_attack_coverage(
        ALL_RULES,
        get_rule_states(db),
    )

    search = q.strip()
    term = search.casefold()

    filtered = []

    for row in coverage["rows"]:
        rule = row["rule"]

        if state == "active" and (
            not row["enabled"]
            or row["training"]
            or not row["mappings"]
        ):
            continue

        if state == "disabled" and row["enabled"]:
            continue

        if state == "training" and not row["training"]:
            continue

        if state == "unmapped" and row["mappings"]:
            continue

        mappings = [
            item for item in row["mappings"]
            if (
                not tactic or item.tactic_id == tactic
            ) and (
                not technique
                or item.technique_id == technique
            )
        ]

        if (tactic or technique) and not mappings:
            continue

        searchable = [
            rule.id,
            rule.title,
            rule.source,
            rule.description,
        ]

        for item in mappings:
            searchable.extend([
                item.technique_id,
                item.technique_name,
                item.tactic_id,
                item.tactic_name,
                item.tactic_title,
                item.note,
            ])

        if term and not any(
            term in value.casefold()
            for value in searchable
        ):
            continue

        filtered.append({
            **row,
            "mappings": mappings,
        })

    return templates.TemplateResponse(
        request=request,
        name="mitre.html",
        context={
            "active_page": "mitre",
            "coverage": coverage,
            "attack_version": ATTACK_VERSION,
            "review_date": ATTACK_REVIEW_DATE,
            "version_url": ATTACK_VERSION_SOURCE,
            "tactic_options": TACTICS,
            "technique_options": dict(
                sorted(TECHNIQUES.items())
            ),
            "rows": filtered,
            "search_filter": search,
            "tactic_filter": tactic,
            "technique_filter": technique,
            "state_filter": state,
        },
        headers={"Cache-Control": "no-store"},
    )
