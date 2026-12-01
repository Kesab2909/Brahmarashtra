"""Canonical connector contracts and raw signal payload DTOs."""

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, HttpUrl, field_validator

from app.db.models import EvidenceScope, SignalCategory


class RawSignalPayload(BaseModel):
    """Canonical DTO emitted by all acquisition connectors before normalization."""

    source_name: str = Field(..., min_length=1)
    external_id: str = Field(..., min_length=1)
    source_url: HttpUrl
    company_name: str | None = None
    domain_hint: str | None = None
    github_org_hint: str | None = None
    signal_type: str = Field(..., min_length=1)
    signal_category: SignalCategory
    evidence_scope: EvidenceScope
    raw_excerpt: str = Field(..., min_length=1)
    structured_data: dict[str, Any] = Field(default_factory=dict)
    captured_at: datetime

    @field_validator("raw_excerpt")
    @classmethod
    def validate_raw_excerpt_not_blank(cls, value: str) -> str:
        """Reject empty or whitespace-only evidence excerpts."""
        if not value.strip():
            raise ValueError("raw_excerpt must contain non-whitespace content")
        return value


class BaseConnector(ABC):
    """Abstract contract implemented by all Phase 6+ acquisition connectors."""

    source_name: str

    @abstractmethod
    async def fetch_new(self, since: datetime) -> list[RawSignalPayload]:
        """Fetch new raw signal payloads observed at or after `since`."""
