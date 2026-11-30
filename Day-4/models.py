"""
Day-4 Module 1: Pydantic Structured Output Schemas
Validates security incident records before logging to Google Sheets or CSV.
"""

from __future__ import annotations

from typing import List, Literal

from pydantic import BaseModel, Field, field_validator

SeverityLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class IncidentRecord(BaseModel):
    """Validated security incident record ready for incident logging."""

    incident_id: str = Field(
        ...,
        min_length=3,
        description="Unique incident identifier, e.g., INC-001",
    )
    category: str = Field(
        ...,
        min_length=2,
        description="Security event category, e.g., PRIVILEGED_ACCOUNT_ACTIVITY",
    )
    severity: SeverityLevel = Field(
        ...,
        description="Risk classification level: LOW, MEDIUM, HIGH, or CRITICAL",
    )
    username: str = Field(
        default="unknown",
        description="Affected username, or 'unknown' if not available",
    )
    source_ip: str = Field(
        default="unknown",
        description="Relevant source IP address, or 'unknown' if not available",
    )
    event_count: int = Field(
        ...,
        ge=1,
        description="Number of related security events (must be >= 1)",
    )
    summary: str = Field(
        ...,
        min_length=5,
        description="Short plain-English summary of the observed security incident",
    )
    recommended_action: str = Field(
        ...,
        min_length=5,
        description="Defensive, read-only recommended action for human review",
    )

    @field_validator("incident_id", "category", "summary", "recommended_action")
    @classmethod
    def _strip_required_text(cls, value: str) -> str:
        cleaned = (value or "").strip()
        if not cleaned:
            raise ValueError("Field cannot be blank or whitespace.")
        return cleaned

    @field_validator("username", "source_ip", mode="before")
    @classmethod
    def _default_unknown_if_empty(cls, value: object) -> str:
        if value is None:
            return "unknown"
        cleaned = str(value).strip()
        return cleaned if cleaned else "unknown"

    def to_row(self) -> List[object]:
        """Convert validated record into an ordered spreadsheet/CSV row."""
        return [
            self.incident_id,
            self.category,
            self.severity,
            self.username,
            self.source_ip,
            self.event_count,
            self.summary,
            self.recommended_action,
        ]
