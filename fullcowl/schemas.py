"""HTTP request/response schemas."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class DecisionRequest(BaseModel):
    decision: Literal["approve", "reject", "close_false_positive"]
    reason: str = ""


class FindingIngest(BaseModel):
    scanner: str = "ingest"
    rule_id: str
    severity: str = "medium"
    title: str | None = None
    description: str = ""
    path: str = ""
    start_line: int = 0
    end_line: int = 0
    snippet: str = ""
    fingerprint: str | None = None
    tier: str = "T2"
    properties: dict[str, Any] = Field(default_factory=dict)
    repro: dict[str, Any] = Field(default_factory=dict)
    fix: dict[str, Any] = Field(default_factory=dict)


class RepositoryCreate(BaseModel):
    owner: str
    name: str
    installation_id: int
    default_branch: str = "main"
    enabled: bool = True
    scanner_config: dict[str, Any] = Field(default_factory=dict)
    sandbox_image: str | None = None
    test_command: list[str] | None = None


class TokenCreate(BaseModel):
    name: str
    scopes: list[str] = Field(default_factory=lambda: ["security_engineer"])


class ScanRequest(BaseModel):
    repository_id: str
    ref: str | None = None
