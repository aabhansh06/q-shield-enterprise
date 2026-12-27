"""Paginated REST API response schemas for Secure Communications Engine."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from app.modules.communications import (
    CommKeyEventSummary,
    CommMessageSummary,
    CommSessionSummary,
    ConversationSummary,
    ParticipantSummary,
)


class ConversationListResponse(BaseModel):
    """Paginated listing of authenticated tenant conversations."""

    model_config = ConfigDict(frozen=True)

    items: list[ConversationSummary]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class ParticipantListResponse(BaseModel):
    """Listing of participants within a conversation."""

    model_config = ConfigDict(frozen=True)

    items: list[ParticipantSummary]
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class CommSessionListResponse(BaseModel):
    """Paginated cryptographic session epoch history for a conversation."""

    model_config = ConfigDict(frozen=True)

    items: list[CommSessionSummary]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class CommKeyEventListResponse(BaseModel):
    """Immutable key-lifecycle events for a conversation."""

    model_config = ConfigDict(frozen=True)

    items: list[CommKeyEventSummary]
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class CommMessageListResponse(BaseModel):
    """Paginated authenticated decrypted message stream for a conversation."""

    model_config = ConfigDict(frozen=True)

    items: list[CommMessageSummary]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)
