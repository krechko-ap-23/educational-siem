import hashlib
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBearer,
)
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Agent, Event
from app.schemas import EventIngest, EventRead


router = APIRouter(prefix="/ingest", tags=["ingest"])
agent_bearer = HTTPBearer(
    auto_error=False,
    scheme_name="AgentToken",
)


def require_agent(
    credentials: HTTPAuthorizationCredentials | None = Depends(
        agent_bearer
    ),
    db: Session = Depends(get_db),
):
    token = credentials.credentials if credentials else ""

    if not token.startswith("siem_agent_") or len(token) > 128:
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing agent credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token_hash = hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()

    agent = db.scalar(
        select(Agent).where(
            Agent.token_hash == token_hash,
            Agent.is_active.is_(True),
        )
    )

    if agent is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing agent credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return agent

@router.post(
    "/events",
    response_model=EventRead,
    status_code=201,
)
def ingest_event(
    body: EventIngest,
    response: Response,
    agent: Agent = Depends(require_agent),
    db: Session = Depends(get_db),
):
    cursor = None

    if body.source == "linux.journald":
        cursor = body.payload.get("journal_cursor")

        if (
            not isinstance(cursor, str)
            or not cursor.strip()
            or len(cursor) > 512
            or not cursor.isascii()
        ):
            raise HTTPException(
                status_code=422,
                detail=(
                    "linux.journald requires a non-empty ASCII "
                    "payload.journal_cursor of at most 512 characters"
                ),
            )

    agent_id = agent.id
    event = Event(
        agent_id=agent_id,
        **body.model_dump(),
    )
    db.add(event)
    agent.last_seen_at = datetime.now(timezone.utc)

    try:
        db.commit()
    except IntegrityError as error:
        constraint = getattr(
            getattr(error.orig, "diag", None),
            "constraint_name",
            None,
        )
        db.rollback()

        if (
            constraint != "uq_events_journald_cursor"
            or cursor is None
        ):
            raise HTTPException(
                status_code=409,
                detail="Event could not be stored",
            ) from None

        existing = db.scalar(
            select(Event).where(
                Event.agent_id == agent_id,
                Event.source == "linux.journald",
                Event.payload.op("->>")("journal_cursor") == cursor,
            )
        )

        if existing is None:
            raise HTTPException(
                status_code=409,
                detail="Duplicate event could not be retrieved",
            ) from None

        if (
            existing.occurred_at != body.occurred_at
            or existing.severity != body.severity
            or existing.message != body.message
            or existing.payload != body.payload
        ):
            raise HTTPException(
                status_code=409,
                detail="Journal cursor already exists with different data",
            )

        agent.last_seen_at = datetime.now(timezone.utc)
        db.commit()

        response.status_code = 200
        return existing

    db.refresh(event)
    return event
