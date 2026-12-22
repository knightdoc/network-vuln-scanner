"""Core data models. Every check returns Findings in this shape."""

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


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

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["confidence"] = self.confidence.value
        return data
