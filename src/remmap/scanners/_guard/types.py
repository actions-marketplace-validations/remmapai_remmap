"""Core data types for remmap-guard."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable


class Severity(str, Enum):
    """Finding severity level."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER[self]


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class PolicyAction(str, Enum):
    """Action taken by the guardrail engine."""

    ALLOW = "allow"
    AUDIT = "audit"
    REDACT = "redact"
    BLOCK = "block"


class ContextKind(str, Enum):
    """Input source context being inspected."""

    PROMPT = "prompt"
    TOOL_OUTPUT = "tool_output"


@dataclass(frozen=True)
class Finding:
    """Single security finding detected in scanned text."""

    rule_id: str
    category: str
    severity: Severity
    message: str
    matched_text: str = ""
    start: int | None = None
    end: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity.value,
            "message": self.message,
        }
        if self.matched_text:
            data["matched_text"] = self.matched_text
        if self.start is not None:
            data["start"] = self.start
        if self.end is not None:
            data["end"] = self.end
        if self.metadata:
            data["metadata"] = dict(self.metadata)
        return data


ClassifierCallback = Callable[[str, str], Any]


@dataclass
class GuardConfig:
    """Configuration for the local Guard engine."""

    policy: str = "block"
    block_threshold: Severity = Severity.MEDIUM
    max_decoded_payloads: int = 16
    max_input_chars: int = 200_000
    disabled_rules: set[str] = field(default_factory=set)
    classifier_fn: ClassifierCallback | None = None

    def normalized_policy(self) -> str:
        raw = self.policy.strip().lower()
        if raw == "sanitize":
            return "redact"
        if raw not in {"block", "redact", "audit"}:
            raise ValueError(
                f"Invalid policy {self.policy!r}. Expected 'block', 'redact', 'sanitize', or 'audit'."
            )
        return raw


@dataclass
class GuardResult:
    """Structured result of checking a prompt or tool output."""

    allowed: bool
    flagged: bool
    action: PolicyAction
    context: ContextKind
    findings: list[Finding] = field(default_factory=list)
    sanitized_text: str | None = None
    latency_ms: float = 0.0

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "allowed": self.allowed,
            "flagged": self.flagged,
            "action": self.action.value,
            "context": self.context.value,
            "max_severity": self.max_severity.value if self.max_severity else None,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "latency_ms": round(self.latency_ms, 3),
        }
        if self.sanitized_text is not None:
            data["sanitized_text"] = self.sanitized_text
        return data
