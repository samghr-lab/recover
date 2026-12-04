"""Request bodies (Pydantic v2). extra="forbid": unknown fields are rejected."""
from typing import Dict, Optional
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginIn(_Base):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    tenant: Optional[str] = Field(default=None, max_length=40, pattern=r"^[a-z0-9-]*$")  # site / plant code


class TicketIn(_Base):
    description: str = Field(min_length=5, max_length=2000)
    asset: str = Field(default="", max_length=64)
    category: Optional[str] = Field(default=None, max_length=40)
    requester_name: Optional[str] = Field(default=None, max_length=100)
    requester_email: Optional[str] = Field(default=None, max_length=254)
    channel: Optional[str] = Field(default=None, max_length=30)


class PriorityIn(_Base):
    priority: Literal["P1", "P2", "P3", "P4"]
    reason: str = Field(min_length=3, max_length=300)


class StatusIn(_Base):
    status: Literal["Open", "Resolved"]


class WarningSeenIn(_Base):
    version: Literal["1"]


class AttestationIn(_Base):
    choice: Literal["verified_in_person", "verified_by_phone"]


class RunIn(_Base):
    mission_id: int = Field(ge=1, le=1000)
    params: Dict[str, str] = Field(default_factory=dict)
    ticket_id: Optional[int] = Field(default=None, ge=1)
    demo_outcome: Literal["ok", "1", "2", "3", "4"] = "ok"
