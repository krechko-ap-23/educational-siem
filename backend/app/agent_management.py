import hashlib
import secrets
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.models import Agent, Server
from app.schemas import AgentCreate, ServerCreate


def register_server(
    db: Session,
    body: ServerCreate,
    *,
    actor: str = "operator",
) -> Server:
    server = Server(id=uuid4(), **body.model_dump())
    db.add(server)

    append_audit(
        db,
        action="server.register",
        actor=actor,
        target_id=server.id,
    )

    return server


def register_agent(
    db: Session,
    body: AgentCreate,
    *,
    actor: str = "operator",
) -> Agent:
    agent = Agent(
        id=uuid4(),
        is_active=True,
        **body.model_dump(),
    )
    db.add(agent)

    append_audit(
        db,
        action="agent.register",
        actor=actor,
        target_id=agent.id,
        details={"server_id": str(agent.server_id)},
    )

    return agent


def get_agent_for_update(
    db: Session,
    agent_id: UUID,
) -> Agent:
    agent = db.scalar(
        select(Agent)
        .where(Agent.id == agent_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )

    if agent is None:
        raise HTTPException(404, "Agent not found")

    return agent


def apply_agent_state(
    db: Session,
    agent: Agent,
    enabled: bool,
    *,
    actor: str = "operator",
) -> bool:
    previous = agent.is_active

    if previous == enabled:
        return False

    agent.is_active = enabled

    append_audit(
        db,
        action="agent.state",
        actor=actor,
        target_id=agent.id,
        details={
            "previous_enabled": previous,
            "new_enabled": enabled,
        },
    )

    return True


def set_agent_state(
    db: Session,
    agent_id: UUID,
    enabled: bool,
    *,
    actor: str = "operator",
) -> bool:
    agent = get_agent_for_update(db, agent_id)

    return apply_agent_state(
        db, agent, enabled, actor=actor
    )


def rotate_agent_token(
    db: Session,
    agent_id: UUID,
    *,
    actor: str = "operator",
) -> str:
    agent = get_agent_for_update(db, agent_id)

    if not agent.is_active:
        raise HTTPException(409, "Agent is disabled")

    replaced = agent.token_hash is not None

    token = "siem_agent_" + secrets.token_urlsafe(32)

    agent.token_hash = hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()

    append_audit(
        db,
        action="agent.token",
        actor=actor,
        target_id=agent.id,
        details={"replaced": replaced},
    )

    return token
