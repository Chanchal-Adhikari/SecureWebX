"""Plain data containers shared by the scanner modules."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "zeroday")


class ScanCancelled(Exception):
    """The user pressed Stop."""


class ScanLimitReached(Exception):
    """Time or request budget used up; remaining work is skipped."""


class TargetError(ValueError):
    """The target URL is invalid or not allowed."""


@dataclass
class FindingData:
    check_id: str
    severity: str                 # critical | high | medium | low | zeroday
    title: str
    description: str
    remediation: str
    endpoint: str = "/"
    parameter: str | None = None
    evidence: str | None = None
    owasp: str | None = None
    cwe: str | None = None
    cve: str | None = None
    module: str = "General"
    compliance: bool = False


@dataclass
class Resp:
    url: str
    status: int
    headers: Any                  # case-insensitive mapping
    text: str
    content_type: str
    elapsed: float
    set_cookies: list[str] = field(default_factory=list)
    redirect_to: str | None = None
    history: list[tuple[int, str]] = field(default_factory=list)

    @property
    def is_html(self) -> bool:
        return "html" in self.content_type

    @property
    def is_json(self) -> bool:
        return "json" in self.content_type


@dataclass
class Form:
    action: str
    method: str                   # get | post
    inputs: list[dict]
    id: str = ""
    enctype: str = ""


@dataclass
class Page:
    url: str
    status: int
    depth: int
    resp: Resp
    links: list[str] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    scripts: list[dict] = field(default_factory=list)       # {src, integrity, crossorigin}
    stylesheets: list[dict] = field(default_factory=list)
    inline_scripts: list[str] = field(default_factory=list)
    comments: list[str] = field(default_factory=list)
    meta: dict = field(default_factory=dict)
    title: str = ""
    is_api: bool = False

    @property
    def text(self) -> str:
        return self.resp.text
