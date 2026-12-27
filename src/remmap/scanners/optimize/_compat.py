"""Adapter bridging the 4 optimization pillar scanners to canonical RemMap Findings."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from remmap.models import Finding as CanonicalFinding
from remmap.rules import RULES, make_finding

OPT_PILLARS: dict[str, str] = {
    "OPT-MCP-001": "mcp-schema", "OPT-MCP-002": "mcp-schema", "OPT-MCP-003": "mcp-schema",
    "OPT-MCP-005": "mcp-schema", "OPT-MCP-006": "mcp-schema",
    "OPT-PROMPT-001": "prompt-efficiency", "OPT-PROMPT-002": "prompt-efficiency", "OPT-PROMPT-003": "prompt-efficiency",
    "OPT-PROMPT-005": "prompt-efficiency",
    "OPT-COST-001": "cost-cache", "OPT-COST-003": "cost-cache", "OPT-COST-005": "cost-cache",
    "OPT-HEALTH-001": "runtime-health", "OPT-HEALTH-002": "runtime-health", "OPT-HEALTH-003": "runtime-health",
    "OPT-HEALTH-004": "runtime-health",
}

@dataclass
class ToolSchemaStats:
    """Estimated token and size metrics for a discovered MCP/tool manifest."""
    file: str
    format: str = "mcp"
    tool_count: int = 0
    server_count: int = 0
    total_tokens: int = 0
    total_bytes: int = 0
    total_chars: int = 0
    max_schema_depth: int = 0
    verbose_descriptions: int = 0
    per_tool_tokens: list = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.per_tool_tokens is None:
            self.per_tool_tokens = []

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "tool_count": self.tool_count,
            "server_count": self.server_count,
            "estimated_tokens": self.total_tokens,
            "token_estimate_method": "heuristic",
            "max_schema_depth": self.max_schema_depth,
            "verbose_descriptions": self.verbose_descriptions,
        }

def make_opt_finding(
    *,
    rule_id: str,
    title: str = "",
    pillar: str = "",
    severity: str = "",
    file: str = "",
    line: int = 1,
    message: str = "",
    remediation: str = "",
    estimated_token_savings: int = 0,
    evidence: str = "",
    **extra: Any,
) -> CanonicalFinding:
    meta: dict[str, Any] = {"pillar": pillar or OPT_PILLARS.get(rule_id, "optimize")}
    if estimated_token_savings > 0:
        meta["estimated_reclaimable_tokens"] = int(estimated_token_savings)
        meta["token_estimate_method"] = "heuristic"
    if extra:
        meta.update(extra)
    return make_finding(rule_id, file, message or title, line=max(1, line), evidence=evidence, metadata=meta)
