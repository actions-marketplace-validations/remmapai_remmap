"""Zero-config, read-only local AI security & optimization discovery ('remmap doctor').

Discovers the current repository, common local AI harness configs (Claude Code,
Claude Desktop, Cursor, Codex, OpenClaw, VS Code MCP), and localhost LLM runtimes
(Ollama, llama.cpp, vLLM). Strictly read-only: NEVER executes any MCP server or
modifies any file.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from remmap.models import Finding, ScanResult
from remmap.runtime import HttpJsonGetter, RuntimeReport, audit_runtime
from remmap.scanners.auto import scan_auto
from remmap.scanners.mcp import scan_mcp
from remmap.scanners.optimize import OptimizeMetrics, scan_optimize_with_metrics
from remmap.watch_logs import scrub_obj


@dataclass
class DiscoveredHarness:
    """A read-only discovered harness configuration file."""

    harness: str
    path: str
    scope: str  # "user" | "project"
    mcp_servers: int = 0
    security_findings: int = 0
    optimize_findings: int = 0
    estimated_schema_tokens: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "harness": self.harness,
            "path": self.path,
            "scope": self.scope,
            "mcp_servers": self.mcp_servers,
            "security_findings": self.security_findings,
            "optimize_findings": self.optimize_findings,
            "estimated_schema_tokens": self.estimated_schema_tokens,
        }


@dataclass
class DoctorReport:
    """Combined output of 'remmap doctor'."""

    target: str
    security_scan: ScanResult
    optimize_scan: ScanResult
    optimize_metrics: OptimizeMetrics
    harnesses: list[DiscoveredHarness]
    harness_findings: list[Finding]
    runtime_report: RuntimeReport
    security_score: int = 100

    def all_findings(self) -> list[Finding]:
        return [
            *self.security_scan.findings,
            *self.optimize_scan.findings,
            *self.harness_findings,
            *self.runtime_report.scan_result.findings,
        ]

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "target": self.target,
            "security_score": self.security_score,
            "optimization_health_score": self.optimize_metrics.health_score,
            "estimated_reclaimable_tokens_per_turn": self.optimize_metrics.estimated_reclaimable_tokens,
            "token_estimate_method": "heuristic",
            "repo_security": {
                "scanners_run": self.security_scan.scanners_run,
                "files_scanned": self.security_scan.files_scanned,
                "summary": self.security_scan.summary(),
                "findings": [f.to_dict() for f in self.security_scan.findings],
            },
            "repo_optimize": {
                "files_scanned": self.optimize_scan.files_scanned,
                "summary": self.optimize_scan.summary(),
                "metrics": self.optimize_metrics.to_dict(),
                "findings": [f.to_dict() for f in self.optimize_scan.findings],
            },
            "harnesses": [h.to_dict() for h in self.harnesses],
            "harness_findings": [f.to_dict() for f in self.harness_findings],
            "runtime": self.runtime_report.to_dict(),
            "next_steps": [
                "remmap fix --dry-run",
                "remmap init",
                "remmap watch status  # optional; watch stays off until enabled",
            ],
        }
        return scrub_obj(payload)


def _candidate_user_harnesses(home: Path) -> list[tuple[str, Path]]:
    return [
        ("Claude Code", home / ".claude.json"),
        ("Claude Code Settings", home / ".claude" / "settings.json"),
        ("Claude Code Instructions", home / ".claude" / "CLAUDE.md"),
        ("Claude Desktop (macOS)", home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"),
        ("Claude Desktop (Linux)", home / ".config" / "Claude" / "claude_desktop_config.json"),
        ("Claude Desktop (Windows)", home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json"),
        ("Cursor MCP", home / ".cursor" / "mcp.json"),
        ("Codex Config", home / ".codex" / "config.toml"),
        ("OpenClaw", home / ".openclaw" / "openclaw.json"),
        ("VS Code MCP (macOS)", home / "Library" / "Application Support" / "Code" / "User" / "mcp.json"),
        ("VS Code MCP (Linux)", home / ".config" / "Code" / "User" / "mcp.json"),
        ("VS Code MCP (Windows)", home / "AppData" / "Roaming" / "Code" / "User" / "mcp.json"),
    ]


def _candidate_project_harnesses(root: Path) -> list[tuple[str, Path]]:
    return [
        ("Project MCP", root / ".mcp.json"),
        ("Cursor Project MCP", root / ".cursor" / "mcp.json"),
        ("VS Code Project MCP", root / ".vscode" / "mcp.json"),
        ("Claude Project Settings", root / ".claude" / "settings.json"),
        ("Codex Project Config", root / ".codex" / "config.toml"),
    ]


def _count_mcp_servers(path: Path) -> int:
    suffix = path.suffix.lower()
    if suffix == ".toml":
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return 0
        from remmap.scanners.mcp import _parse_mcp_toml

        parsed = _parse_mcp_toml(text) or {}
        servers = parsed.get("mcp_servers")
        return len(servers) if isinstance(servers, dict) else 0
    if suffix != ".json":
        return 0
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return 0
    if not isinstance(data, dict):
        return 0
    for key in ("mcpServers", "servers", "mcp_servers"):
        val = data.get(key)
        if isinstance(val, dict):
            return len(val)
    return 0


def _compute_security_score(findings: list[Finding]) -> int:
    weights = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}
    penalty = sum(weights.get(f.severity.value, 0) for f in findings)
    return max(0, 100 - penalty)


def run_doctor(
    target: str | Path = ".",
    *,
    home_dir: str | Path | None = None,
    include_user_harnesses: bool = True,
    offline: bool = False,
    env: dict[str, str] | None = None,
    http_getter: HttpJsonGetter | None = None,
) -> DoctorReport:
    """Execute zero-config read-only discovery across repo, harnesses, and localhost runtimes."""
    root = Path(target).resolve()
    home = Path(home_dir).resolve() if home_dir is not None else Path.home()

    sec_scan = scan_auto(root)
    opt_scan, opt_metrics = scan_optimize_with_metrics(root)

    harnesses: list[DiscoveredHarness] = []
    harness_findings: list[Finding] = []
    seen_paths: set[Path] = set()

    candidates: list[tuple[str, Path, str]] = [
        (name, p, "project") for name, p in _candidate_project_harnesses(root)
    ]
    if include_user_harnesses:
        candidates.extend((name, p, "user") for name, p in _candidate_user_harnesses(home))

    for name, path, scope in candidates:
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved in seen_paths or not path.is_file():
            continue
        seen_paths.add(resolved)

        srv_count = _count_mcp_servers(path)
        sec_f = scan_mcp(path).findings if path.suffix.lower() in (".json", ".toml", ".yaml", ".yml") else []
        opt_res, opt_m = scan_optimize_with_metrics(path)

        harnesses.append(
            DiscoveredHarness(
                harness=name,
                path=str(path),
                scope=scope,
                mcp_servers=srv_count,
                security_findings=len(sec_f),
                optimize_findings=len(opt_res.findings),
                estimated_schema_tokens=opt_m.estimated_schema_tokens,
            )
        )
        # Only add user-scope findings here so project-scope files aren't double-counted
        if scope == "user":
            harness_findings.extend(sec_f)
            harness_findings.extend(opt_res.findings)

    rt_report = audit_runtime(offline=offline, env=env, http_getter=http_getter)

    all_sec = [
        *sec_scan.findings,
        *[f for f in harness_findings if f.scanner != "optimize"],
        *rt_report.scan_result.findings,
    ]
    sec_score = _compute_security_score(all_sec)

    return DoctorReport(
        target=str(target),
        security_scan=sec_scan,
        optimize_scan=opt_scan,
        optimize_metrics=opt_metrics,
        harnesses=harnesses,
        harness_findings=harness_findings,
        runtime_report=rt_report,
        security_score=sec_score,
    )


def format_doctor_text(report: DoctorReport) -> str:
    sec_sum = report.security_scan.summary()
    opt_sum = report.optimize_scan.summary()
    lines = [
        "RemMap Doctor — Read-Only AI Security & Optimization Checkup",
        "=" * 60,
        f"Target: {report.target}",
        f"Security Score: {report.security_score}/100 | Optimization Health: {report.optimize_metrics.health_score}/100",
        f"Estimated Reclaimable Tokens/Turn (heuristic): ~{report.optimize_metrics.estimated_reclaimable_tokens}",
        "",
        f"Repository Security Findings: {sec_sum['total']} "
        f"(critical={sec_sum['critical']}, high={sec_sum['high']}, medium={sec_sum['medium']}, low={sec_sum['low']})",
        f"Repository Optimization Findings: {opt_sum['total']} "
        f"(high={opt_sum['high']}, medium={opt_sum['medium']}, low={opt_sum['low']})",
        "",
        f"Discovered Harness Configs ({len(report.harnesses)}):",
    ]
    if not report.harnesses:
        lines.append("  (none detected)")
    else:
        for h in report.harnesses:
            lines.append(
                f"  - [{h.scope}] {h.harness}: {h.path} "
                f"(mcp_servers={h.mcp_servers}, sec={h.security_findings}, opt={h.optimize_findings})"
            )

    lines.append("")
    up_rt = [r for r in report.runtime_report.runtimes if r.reachable]
    lines.append(f"Localhost LLM Runtimes Running: {len(up_rt)}")
    for r in up_rt:
        lines.append(
            f"  - {r.name} @ {r.endpoint} ({len(r.installed_models)} installed, {len(r.loaded_models)} loaded)"
        )
    if report.runtime_report.scan_result.findings:
        lines.append(f"Runtime Findings: {len(report.runtime_report.scan_result.findings)}")
        for f in report.runtime_report.scan_result.findings:
            lines.append(f"  - [{f.severity.value.upper()}] {f.rule_id}: {f.message}")

    top_findings = sorted(report.all_findings(), key=lambda f: (-f.severity.rank, f.rule_id))[:8]
    if top_findings:
        lines.append("")
        lines.append("Top Findings:")
        for f in top_findings:
            lines.append(f"  [{f.severity.value.upper()}] {f.rule_id} ({f.target}:{f.line}) — {f.title}")

    lines.append("")
    lines.append("Next Steps:")
    lines.append("  remmap fix --dry-run                 # Preview safe deterministic fixes")
    lines.append("  remmap init                          # Add pre-commit, CI & harness hooks")
    lines.append("  remmap watch status                    # Optional local event log; off by default")
    return "\n".join(lines) + "\n"
