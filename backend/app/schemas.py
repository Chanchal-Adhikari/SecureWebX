"""Pydantic request/response models."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

_EMAIL_RE = re.compile(r"^[a-z0-9_%+-]+(\.[a-z0-9_%+-]+)*@([a-z0-9-]+\.)+[a-z]{2,}$")


def _clean_email(value: str) -> str:
    value = value.strip().lower()
    if len(value) > 254 or not _EMAIL_RE.match(value):
        raise ValueError("Enter a valid email address.")
    return value


class SignupIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    email: str
    password: str = Field(min_length=8, max_length=128)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = " ".join(v.split())
        if not v:
            raise ValueError("Enter your full name.")
        return v

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        return _clean_email(v)


class LoginIn(BaseModel):
    email: str
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        return v.strip().lower()


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    email: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


class ScanCreate(BaseModel):
    target_url: str = Field(min_length=4, max_length=2048)
    depth: Literal["shallow", "full", "heuristic"] = "shallow"


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    check_id: str
    severity: str
    title: str
    description: str
    remediation: str
    endpoint: str
    parameter: str | None = None
    evidence: str | None = None
    owasp: str | None = None
    cwe: str | None = None
    cve: str | None = None
    module: str
    compliance: bool


class LogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    seq: int
    t: float
    level: str
    message: str


class Counts(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    zeroday: int = 0
    compliance: int = 0
    total: int = 0


class ScanSummary(BaseModel):
    id: int
    target_url: str
    depth: str
    status: str
    progress: int
    score: int | None
    counts: Counts
    created_at: datetime
    finished_at: datetime | None


class ScanDetail(BaseModel):
    id: int
    target_url: str
    depth: str
    status: str
    progress: int
    pages_crawled: int
    requests_made: int
    checks_run: int
    checks_total: int
    score: int | None
    error: str | None
    counts: Counts
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    findings: list[FindingOut]
    logs: list[LogOut]
    next_log_seq: int
    last_finding_id: int
