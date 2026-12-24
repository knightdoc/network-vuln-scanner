"""Core data models. Every check returns Findings in this shape."""

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[self.value]


class Confidence(str, Enum):
    CONFIRMED = "confirmed"  # directly observed
    POTENTIAL = "potential"  # inferred, e.g. banner-to-CVE match


@dataclass
class Finding:
    id: str
    title: str
    severity: Severity
    confidence: Confidence
    host: str
    evidence: str
    remediation: str
    port: int | None = None
    references: list[str] = field(default_factory=list)
    status: str = "open"
    # Close-the-loop guidance (filled by guidance.enrich)
    why_it_matters: str = ""
    fix_steps: list[str] = field(default_factory=list)
    effort: str = ""
    downtime_risk: str = ""
    verify: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["confidence"] = self.confidence.value
        return data


@dataclass
class PortResult:
    port: int
    state: str  # open | closed | filtered
    service: str = "unknown"
    banner: str = ""
    latency_ms: float | None = None
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class HostResult:
    target: str
    ip: str
    hostname: str = ""
    status: str = "unknown"  # up | unknown (no response)
    ports: list[PortResult] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.state == "open"]

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "ip": self.ip,
            "hostname": self.hostname,
            "status": self.status,
            "ports": [p.to_dict() for p in self.ports],
        }


@dataclass
class ScanResult:
    started_at: str
    finished_at: str
    scope: list[str]
    ports_scanned: list[int]
    hosts: list[HostResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    tool_version: str = ""
    changes: dict | None = None  # diff vs previous saved scan (v0.4)

    def summary(self) -> dict:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return {
            "hosts_in_scope": len(self.hosts),
            "hosts_responding": sum(1 for h in self.hosts if h.status == "up"),
            "open_ports": sum(len(h.open_ports) for h in self.hosts),
            "findings_by_severity": counts,
            "findings_total": len(self.findings),
        }

    def to_dict(self) -> dict:
        return {
            "tool": "network-vuln-scanner",
            "tool_version": self.tool_version,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "scope": self.scope,
            "ports_scanned": self.ports_scanned,
            "summary": self.summary(),
            "hosts": [h.to_dict() for h in self.hosts],
            "findings": [f.to_dict() for f in self.findings],
            "changes": self.changes,
        }
