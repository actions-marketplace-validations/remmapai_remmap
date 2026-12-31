"""RemMap Agent & MCP Optimization Scanner ('remmap optimize <path>')."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from remmap.models import Finding, ScanResult
from remmap.scanners.common import deduplicate_findings

from ._compat import ToolSchemaStats
from .cost_cache import scan_cost_file
from .mcp_bloat import scan_mcp_json
from .prompt_eff import is_prompt_instruction_file, scan_prompt_file
from .a2a_eff import scan_a2a_efficiency
from .runtime_health import scan_health_file

_SKIP_DIRS: set[str] = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build", ".eggs", ".tox", "coverage", "target"}
_SCANNABLE_SUFFIXES: set[str] = {".json", ".md", ".txt", ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".yaml", ".yml"}
MAX_FILE_BYTES = 2 * 1024 * 1024

@dataclass
class OptimizeMetrics:
    estimated_schema_tokens: int = 0
    estimated_prompt_tokens: int = 0
    estimated_reclaimable_tokens: int = 0
    health_score: int = 100
    by_pillar: dict[str, int] = field(default_factory=lambda: {"mcp-schema": 0, "prompt-efficiency": 0, "cost-cache": 0, "runtime-health": 0})
    schema_stats: list[ToolSchemaStats] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "estimated_schema_tokens": self.estimated_schema_tokens,
            "estimated_prompt_tokens": self.estimated_prompt_tokens,
            "estimated_reclaimable_tokens": self.estimated_reclaimable_tokens,
            "token_estimate_method": "heuristic",
            "health_score": self.health_score,
            "by_pillar": dict(self.by_pillar),
            "schema_stats": [s.to_dict() for s in self.schema_stats],
        }

def is_optimize_file(path: Path) -> bool:
    return path.suffix.lower() in _SCANNABLE_SUFFIXES or is_prompt_instruction_file(path)

def _discover_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for item in sorted(target.rglob('*')):
        if not item.is_file():
            continue
        if any(part in _SKIP_DIRS for part in item.relative_to(target).parts):
            continue
        if is_optimize_file(item):
            files.append(item)
    return files

def scan_optimize_with_metrics(target_path: str | Path) -> tuple[ScanResult, OptimizeMetrics]:
    root = Path(target_path)
    result = ScanResult(subcommand="optimize", target=str(target_path), scanners_run=["optimize"])
    metrics = OptimizeMetrics()
    if not root.exists():
        result.errors.append(f"Target does not exist: {target_path}")
        return result, metrics
    resolved = root.resolve()
    files = _discover_files(resolved)
    findings: list[Finding] = []
    for fpath in files:
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        result.files_scanned += 1
        rel_path = fpath.name if resolved.is_file() else fpath.relative_to(resolved).as_posix()
        if fpath.suffix.lower() == ".json":
            mcp_findings, stats = scan_mcp_json(fpath, rel_path, text)
            findings.extend(mcp_findings)
            if stats is not None:
                metrics.schema_stats.append(stats)
        prompt_findings, p_tokens = scan_prompt_file(fpath, rel_path, text, scan_root=resolved if resolved.is_dir() else None)
        findings.extend(prompt_findings)
        metrics.estimated_prompt_tokens += p_tokens
        findings.extend(scan_cost_file(fpath, rel_path, text))
        findings.extend(scan_health_file(fpath, rel_path, text))
        findings.extend(scan_a2a_efficiency(fpath, text, rel_path))
    # Wave 3 full FinOps parity (7 additional rules from _agent_optimize)
    try:
        from remmap.rules import RULES, make_finding
        from remmap.scanners._agent_optimize.engine import scan_path as _deep_opt_scan

        _MISSING_OPT = {
            "OPT-COST-002",
            "OPT-COST-004",
            "OPT-HEALTH-005",
            "OPT-HEALTH-006",
            "OPT-MCP-004",
            "OPT-PROMPT-004",
            "OPT-PROMPT-006",
        }
        deep_opt = _deep_opt_scan(resolved)
        for df in getattr(deep_opt, "findings", []):
            rid = str(getattr(df, "rule_id", "") or "")
            if rid not in _MISSING_OPT or rid not in RULES:
                continue
            target_rel = str(getattr(df, "file", "") or getattr(df, "target", "") or "")
            converted = make_finding(
                rid,
                target=target_rel or str(target_path),
                line=int(getattr(df, "line", 1) or 1),
                message=str(getattr(df, "message", "") or ""),
                evidence=str(getattr(df, "evidence", "") or "")[:300],
                metadata=dict(getattr(df, "metadata", {}) or {}),
            )
            if rid in ("OPT-COST-004", "OPT-PROMPT-004"):
                from remmap.models import Severity
                from remmap.scanners.optimization_precision import nonproduction_context, zero_savings
                if rid == "OPT-PROMPT-004":
                    converted.severity = Severity.LOW
                else:
                    kind = nonproduction_context(converted.target)
                    if kind == "test":
                        converted.severity = Severity.INFO
                        zero_savings(converted, "informational", "Test context; excluded from per-turn savings.", Severity.INFO)
            findings.append(converted)
    except Exception:
        pass

    try:
        from remmap.scanners.optimization import scan_optimization

        pillar_res = scan_optimization(resolved)
        findings.extend(pillar_res.findings)
        if "optimization" not in result.scanners_run:
            result.scanners_run.append("optimization")
    except Exception:
        pass

    findings = deduplicate_findings(findings)
    findings.sort(key=lambda f: (-f.severity.rank, f.target, f.line, f.rule_id))
    result.findings = findings
    penalty_map = {"critical": 15, "high": 10, "medium": 5, "low": 2, "info": 0}
    penalty = 0
    for f in findings:
        pillar = str(f.metadata.get("pillar", "optimize"))
        if pillar in metrics.by_pillar:
            metrics.by_pillar[pillar] += 1
        metrics.estimated_reclaimable_tokens += int(f.metadata.get("estimated_reclaimable_tokens", 0))
        penalty += penalty_map.get(f.severity.value, 2)
    metrics.estimated_schema_tokens = sum(s.total_tokens for s in metrics.schema_stats)
    metrics.health_score = max(0, 100 - penalty)
    return result, metrics

def scan_optimize(target_path: str | Path) -> ScanResult:
    result, _ = scan_optimize_with_metrics(target_path)
    return result
