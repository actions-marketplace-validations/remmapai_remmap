"""Core data models for RemMap findings, rules, and scan results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Normalized finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"

    @property
    def ocsf_severity_id(self) -> int:
        return {
            Severity.INFO: 1,
            Severity.LOW: 2,
            Severity.MEDIUM: 3,
            Severity.HIGH: 4,
            Severity.CRITICAL: 5,
        }[self]

    @property
    def ocsf_severity_name(self) -> str:
        return {
            Severity.INFO: "Informational",
            Severity.LOW: "Low",
            Severity.MEDIUM: "Medium",
            Severity.HIGH: "High",
            Severity.CRITICAL: "Critical",
        }[self]


@dataclass(frozen=True)
class RuleMetadata:
    """Static definition of a RemMap security rule."""

    rule_id: str
    scanner: str
    title: str
    description: str
    severity: Severity
    remediation: str
    cwe: tuple[str, ...] = ()
    owasp_agentic: tuple[str, ...] = ()
    owasp_mcp: tuple[str, ...] = ()
    mitre_atlas: tuple[str, ...] = ()
    eu_ai_act: tuple[str, ...] = ()

    @property
    def help_uri(self) -> str:
        return f"https://remmap.com/tools#rule-{self.rule_id.lower()}"

    @property
    def tags(self) -> list[str]:
        result: list[str] = [f"scanner/{self.scanner}"]
        for tag in self.owasp_agentic:
            result.append(f"OWASP-Agentic/{tag}")
        for tag in self.owasp_mcp:
            result.append(f"OWASP-MCP/{tag}")
        for tag in self.mitre_atlas:
            result.append(f"MITRE-ATLAS/{tag}")
        for tag in self.eu_ai_act:
            result.append(f"EU-AI-Act/{tag}")
        for cwe in self.cwe:
            result.append(cwe)
        return result


@dataclass
class Finding:
    """A single security finding emitted by a RemMap scanner."""

    rule_id: str
    scanner: str
    title: str
    message: str
    severity: Severity
    target: str
    line: int = 1
    evidence: str = ""
    remediation: str = ""
    cwe: tuple[str, ...] = ()
    owasp_agentic: tuple[str, ...] = ()
    owasp_mcp: tuple[str, ...] = ()
    mitre_atlas: tuple[str, ...] = ()
    eu_ai_act: tuple[str, ...] = ()
    help_uri: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "scanner": self.scanner,
            "title": self.title,
            "message": self.message,
            "severity": self.severity.value,
            "target": self.target,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cwe": list(self.cwe),
            "owasp_agentic": list(self.owasp_agentic),
            "owasp_mcp": list(self.owasp_mcp),
            "mitre_atlas": list(self.mitre_atlas),
            "eu_ai_act": list(self.eu_ai_act),
            "help_uri": self.help_uri or f"https://remmap.com/tools#rule-{self.rule_id.lower()}",
            "metadata": self.metadata,
        }


@dataclass
class ScanResult:
    """Aggregated output of one or more RemMap scanners."""

    subcommand: str
    target: str
    findings: list[Finding] = field(default_factory=list)
    scanners_run: list[str] = field(default_factory=list)
    files_scanned: int = 0
    errors: list[str] = field(default_factory=list)
    suppressed: int = 0
    inventory: list[dict[str, Any]] = field(default_factory=list)
    exposure: list[dict[str, Any]] = field(default_factory=list)
    llm_summary: dict[str, Any] = field(default_factory=dict)
    llm_suggestions: list[dict[str, Any]] = field(default_factory=list)
    llm_suppressed: list[Finding] = field(default_factory=list)
    baseline: dict[str, Any] = field(default_factory=dict)

    def summary(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        counts["total"] = len(self.findings)
        return counts

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def should_fail(self, fail_on: str) -> bool:
        if fail_on == "none" or not self.findings:
            return False
        threshold = Severity(fail_on)
        return any(
            f.severity.rank >= threshold.rank
            and not (isinstance(f.metadata, dict) and f.metadata.get("baselined"))
            for f in self.findings
        )
