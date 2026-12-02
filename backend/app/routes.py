from app.agent_management import (
    register_server,
    register_agent,
    get_agent_for_update,
    apply_agent_state,
    rotate_agent_token,
)

from pydantic import AwareDatetime
from app.schemas import AgentTokenRead, Severity, IPAddress
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.auth import require_admin
from app.secret_redaction import redact_secrets
from app.database import get_db
from app.models import Agent,Alert, Event, Server
from app.schemas import (
    AgentCreate,
    AgentPatch,
    AgentRead,
    AlertRead,
    EventCreate,
    EventPatch,
    EventRead,
    ServerCreate,
    ServerPatch,
    ServerRead,
)


router = APIRouter(dependencies=[Depends(require_admin)])


def get_record(db, model, record_id):
    record = db.get(model, record_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Record not found")
    return record


def commit(db):
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=(
                "Database constraint conflict: duplicate value, "
                "missing parent, or record is still referenced"
            ),
        ) from None


def register_crud(resource, model, create_schema, patch_schema, read_schema, *, include_list=True):
    resource_router = APIRouter(
        prefix=f"/{resource}",
        tags=[resource],
    )

    @resource_router.post(
        "",
        response_model=read_schema,
        status_code=201,
        name=f"create_{resource}",
    )
    def create_record(
        body: create_schema,
        db: Session = Depends(get_db),
    ):
        data = body.model_dump()

        if model is Event:
            for field in ("message", "payload"):
                if field in data:
                    data[field] = redact_secrets(data[field])

        if model is Server:
            record = register_server(
                db, body, actor="api_admin"
            )
        elif model is Agent:
            record = register_agent(
                db, body, actor="api_admin"
            )
        else:
            record = model(**data)
            db.add(record)

        commit(db)
        db.refresh(record)
        return record

    if include_list:
        @resource_router.get(
            "",
            response_model=list[read_schema],
            name=f"list_{resource}",
        )
        def list_records(
            limit: int = Query(default=50, ge=1, le=200),
            offset: int = Query(default=0, ge=0),
            db: Session = Depends(get_db),
        ):
            statement = (
                select(model)
                .order_by(model.id)
                .offset(offset)
                .limit(limit)
            )
            return db.scalars(statement).all()

    @resource_router.get(
        "/{record_id}",
        response_model=read_schema,
        name=f"read_{resource}",
    )
    def read_record(
        record_id: UUID,
        db: Session = Depends(get_db),
    ):
        return get_record(db, model, record_id)

    @resource_router.patch(
        "/{record_id}",
        response_model=read_schema,
        name=f"update_{resource}",
    )
    def update_record(
        record_id: UUID,
        body: patch_schema,
        db: Session = Depends(get_db),
    ):
        record = (
            get_agent_for_update(db, record_id)
            if model is Agent
            else get_record(db, model, record_id)
        )
        changes = body.model_dump(exclude_unset=True)

        if model is Event:
            for field in ("message", "payload"):
                if field in changes:
                    changes[field] = redact_secrets(changes[field])

        for field, value in changes.items():
            if value is None and not model.__table__.columns[field].nullable:
                raise HTTPException(
                    status_code=422,
                    detail=f"Field '{field}' must not be null",
                )

        for field, value in changes.items():
            if model is Agent and field == "is_active":
                apply_agent_state(
                    db, record, value, actor="api_admin"
                )
            else:
                setattr(record, field, value)

        commit(db)
        db.refresh(record)
        return record

    @resource_router.delete(
        "/{record_id}",
        status_code=204,
        response_class=Response,
        name=f"delete_{resource}",
    )
    def delete_record(
        record_id: UUID,
        db: Session = Depends(get_db),
    ):
        record = get_record(db, model, record_id)
        db.delete(record)
        commit(db)
        return Response(status_code=204)

    router.include_router(resource_router)


register_crud("servers", Server, ServerCreate, ServerPatch, ServerRead)
register_crud("agents", Agent, AgentCreate, AgentPatch, AgentRead)
register_crud(
    "events", Event, EventCreate, EventPatch, EventRead,
    include_list=False,
)


@router.get(
    "/events",
    response_model=list[EventRead],
    tags=["events"],
    name="list_events",
)
def list_events(
    server_id: UUID | None = Query(default=None),
    agent_id: UUID | None = Query(default=None),
    severity: Severity | None = Query(default=None),
    source: str | None = Query(
        default=None, min_length=1, max_length=100
    ),
    occurred_from: AwareDatetime | None = Query(default=None),
    occurred_to: AwareDatetime | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    if (
        occurred_from is not None
        and occurred_to is not None
        and occurred_from > occurred_to
    ):
        raise HTTPException(
            status_code=422,
            detail="occurred_from must not be later than occurred_to",
        )

    statement = select(Event)

    if server_id is not None:
        statement = statement.join(
            Agent, Agent.id == Event.agent_id
        ).where(Agent.server_id == server_id)

    if agent_id is not None:
        statement = statement.where(Event.agent_id == agent_id)

    if severity is not None:
        statement = statement.where(Event.severity == severity)

    if source is not None:
        statement = statement.where(Event.source == source)

    if occurred_from is not None:
        statement = statement.where(Event.occurred_at >= occurred_from)

    if occurred_to is not None:
        statement = statement.where(Event.occurred_at <= occurred_to)

    statement = (
        statement
        .order_by(Event.occurred_at.desc(), Event.id.desc())
        .offset(offset)
        .limit(limit)
    )
    return db.scalars(statement).all()


@router.post(
    "/agents/{agent_id}/token",
    response_model=AgentTokenRead,
    tags=["agents"],
)
def issue_agent_token(
    agent_id: UUID,
    response: Response,
    db: Session = Depends(get_db),
):
    token = rotate_agent_token(
        db, agent_id, actor="api_admin"
    )
    commit(db)

    response.headers["Cache-Control"] = "no-store"

    return {
        "agent_id": agent_id,
        "token": token,
    }


@router.get(
    "/alerts",
    response_model=list[AlertRead],
    tags=["alerts"],
)
def list_alerts(
    server_id: UUID | None = Query(default=None),
    rule_id: str | None = Query(
        default=None, min_length=1, max_length=100
    ),
    src_ip: IPAddress | None = Query(default=None),
    synthetic: bool | None = Query(default=None),
    created_from: AwareDatetime | None = Query(default=None),
    created_to: AwareDatetime | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    if (
        created_from is not None
        and created_to is not None
        and created_from > created_to
    ):
        raise HTTPException(
            status_code=422,
            detail="created_from must not be later than created_to",
        )

    statement = select(Alert)

    if server_id is not None:
        statement = statement.where(Alert.server_id == server_id)

    if rule_id is not None:
        statement = statement.where(Alert.rule_id == rule_id)

    if src_ip is not None:
        statement = statement.where(Alert.src_ip == src_ip)

    if synthetic is not None:
        statement = statement.where(Alert.synthetic == synthetic)

    if created_from is not None:
        statement = statement.where(Alert.created_at >= created_from)

    if created_to is not None:
        statement = statement.where(Alert.created_at <= created_to)

    statement = (
        statement
        .order_by(Alert.created_at.desc(), Alert.id.desc())
        .offset(offset)
        .limit(limit)
    )
    return db.scalars(statement).all()


@router.get(
    "/alerts/{alert_id}",
    response_model=AlertRead,
    tags=["alerts"],
)
def read_alert(
    alert_id: UUID,
    db: Session = Depends(get_db),
):
    return get_record(db, Alert, alert_id)
