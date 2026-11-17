from datetime import datetime
from ipaddress import ip_address
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    StrictBool,
)


def normalize_ip(value: str) -> str:
    return str(ip_address(value))


Hostname = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)
]
Name = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)
]
Version = Annotated[str, StringConstraints(min_length=1, max_length=50)]
Message = Annotated[str, StringConstraints(min_length=1, max_length=65536)]
Description = Annotated[str, StringConstraints(max_length=4096)]
IPAddress = Annotated[str, AfterValidator(normalize_ip)]
Severity = Literal["debug", "info", "warning", "error", "critical"]


class InputModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class OutputModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class ServerCreate(InputModel):
    hostname: Hostname
    ip_address: IPAddress | None = None
    description: Description | None = None


class ServerPatch(InputModel):
    hostname: Hostname | None = None
    ip_address: IPAddress | None = None
    description: Description | None = None


class ServerRead(OutputModel):
    id: UUID
    hostname: str
    ip_address: str | None
    description: str | None
    created_at: datetime


class AgentCreate(InputModel):
    server_id: UUID
    name: Name
    version: Version | None = None
    last_seen_at: AwareDatetime | None = None


class AgentPatch(InputModel):
    is_active: StrictBool | None = None
    server_id: UUID | None = None
    name: Name | None = None
    version: Version | None = None
    last_seen_at: AwareDatetime | None = None


class AgentRead(OutputModel):
    is_active: bool
    id: UUID
    server_id: UUID
    name: str
    version: str | None
    last_seen_at: datetime | None
    created_at: datetime


class EventCreate(InputModel):
    agent_id: UUID
    occurred_at: AwareDatetime
    severity: Severity
    source: Name
    message: Message
    payload: dict[str, Any] = Field(default_factory=dict)


class EventPatch(InputModel):
    agent_id: UUID | None = None
    occurred_at: AwareDatetime | None = None
    severity: Severity | None = None
    source: Name | None = None
    message: Message | None = None
    payload: dict[str, Any] | None = None


class EventRead(OutputModel):
    id: UUID
    agent_id: UUID
    occurred_at: datetime
    received_at: datetime
    severity: str
    source: str
    message: str
    payload: dict[str, Any]

class AgentTokenRead(OutputModel):
    agent_id: UUID
    token: str


class EventIngest(InputModel):
    occurred_at: AwareDatetime
    severity: Severity
    source: Name
    message: Message
    payload: dict[str, Any] = Field(default_factory=dict)

class AlertRead(OutputModel):
    id: UUID
    rule_id: str
    server_id: UUID
    src_ip: str | None
    subject_key: str
    synthetic: bool
    window_start: datetime
    window_end: datetime
    event_count: int
    evidence_ids: list[UUID]
    created_at: datetime
    status: str
