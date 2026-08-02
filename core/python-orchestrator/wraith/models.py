"""Pydantic models shared across the orchestrator.

These are the in-memory representations of findings, jobs, and run reports.
They are independent of the JSON contract emitted by the Go/Rust/C
components — those are parsed into these typed models by the adapters in
`wraith.core.adapters`.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, model_validator


class _NullSafeModel(BaseModel):
    """Base model that coerces explicit JSON nulls to empty containers.

    The Go and C engines emit `null` for uninitialised slices / maps rather
    than `[]` / `{}`.  Pydantic rejects that because the annotation says
    ``list[…]``, not ``list[…] | None``.  This validator rewrites those
    nulls *before* Pydantic validates the data, keeping the rest of the
    model definitions clean.
    """

    @model_validator(mode="before")
    @classmethod
    def _coerce_nulls(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        for name, info in cls.model_fields.items():
            if name not in data or data[name] is not None:
                continue
            ann = info.annotation
            origin = getattr(ann, "__origin__", None)
            if origin is list:
                data[name] = []
            elif origin is dict:
                data[name] = {}
        return data


class Severity(str, Enum):
    """Confidence/severity labels, aligned with the scoring pipeline."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNVERIFIED = "unverified"


class Module(str, Enum):
    """Logical scan modules selectable from the CLI."""

    SUBDOMAINS = "subdomains"
    DNS = "dns"
    AXFR = "axfr"
    PORTS = "ports"
    FINGERPRINT = "fingerprint"
    DIRS = "dirs"
    PARAMS = "params"
    VHOST = "vhost"
    VULNS = "vulns"
    HEADERS = "headers"


class Subdomain(_NullSafeModel):
    host: str
    sources: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)


class DNSRecord(_NullSafeModel):
    host: str
    type: str
    values: list[str] = Field(default_factory=list)
    ttl: int = 0


class AXFRResult(_NullSafeModel):
    attempted: bool = False
    vulnerable: bool = False
    nameservers: list[str] = Field(default_factory=list)
    leaked: list[str] = Field(default_factory=list)


class PortResult(_NullSafeModel):
    host: str
    port: int
    protocol: str = "tcp"
    state: str
    service: str = ""
    banner: str = ""


class Technology(_NullSafeModel):
    name: str
    version: str = ""
    hints: list[str] = Field(default_factory=list)


class Fingerprint(_NullSafeModel):
    url: str = ""
    status_code: int = 0
    server: str = ""
    x_powered_by: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    favicon_hash: str = ""
    title: str = ""
    redirected_to: str = ""


class ReconReport(_NullSafeModel):
    tool: str = "wraith-recon"
    version: str = ""
    started_at: datetime | None = None
    finished_at: datetime | None = None
    target: str = ""
    subdomains: list[Subdomain] = Field(default_factory=list)
    dns_records: list[DNSRecord] = Field(default_factory=list)
    axfr: AXFRResult = Field(default_factory=AXFRResult)
    open_ports: list[PortResult] = Field(default_factory=list)
    fingerprint: Fingerprint = Field(default_factory=Fingerprint)
    technologies: list[Technology] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class FuzzHit(_NullSafeModel):
    url: str
    method: str = "GET"
    status: int
    length: int = 0
    words: int = 0
    lines: int = 0
    injected: str = ""
    server: str | None = None
    extra: dict[str, str] = Field(default_factory=dict)
    likely_wildcard: bool = False


class FuzzStats(BaseModel):
    requests_sent: int = 0
    responses_received: int = 0
    errors: int = 0
    hits: int = 0
    elapsed_secs: float = 0.0


class FuzzReport(_NullSafeModel):
    tool: str = "wraith-fuzz"
    version: str = ""
    started_at: str = ""
    finished_at: str = ""
    target: str = ""
    mode: str = "dir"
    hits: list[FuzzHit] = Field(default_factory=list)
    stats: FuzzStats = Field(default_factory=FuzzStats)
    errors: list[str] = Field(default_factory=list)


class MatchRecord(BaseModel):
    """One raw match produced by the C matcher engine."""

    template_id: str
    name: str
    severity: Severity | str
    matched_at: str
    status: int = 0
    extracted: str | None = None


class MatcherReport(_NullSafeModel):
    tool: str = "wraith-match"
    version: str = ""
    templates: int = 0
    responses: int = 0
    matches: list[MatchRecord] = Field(default_factory=list)


class Finding(BaseModel):
    """A verified finding after the multi-stage scoring pipeline.

    This is the canonical output unit: every raw detection that survives
    verification becomes a Finding with a confidence score and evidence.
    """

    id: str
    title: str
    severity: Severity
    confidence: int = Field(ge=0, le=100, description="0-100 confidence score")
    module: str
    target: str
    url: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
    description: str = ""
    references: list[str] = Field(default_factory=list)
    cwe: str = ""
    remediation: str = ""

    @property
    def label(self) -> str:
        """Human-readable confidence label derived from the score."""
        return score_label(self.confidence)


def score_label(score: int) -> str:
    """Map a 0-100 confidence score to a label."""
    if score >= 85:
        return "HIGH"
    if score >= 60:
        return "MEDIUM"
    if score >= 30:
        return "LOW"
    return "UNVERIFIED"


class RunReport(_NullSafeModel):
    """The top-level report for one `wraith scan` invocation."""

    tool: str = "wraith"
    version: str = ""
    started_at: datetime
    finished_at: datetime | None = None
    target: str
    authorized: bool = False
    modules: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    recon: ReconReport | None = None
    fuzz: dict[str, FuzzReport] = Field(default_factory=dict)
    matcher: MatcherReport | None = None
    stats: dict[str, Any] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
