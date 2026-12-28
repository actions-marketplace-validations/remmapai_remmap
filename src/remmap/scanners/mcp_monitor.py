"""MCP endpoint monitoring, tool-list drift, and rug-pull detection (MMON001-MMON006)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from remmap.models import ScanResult
from remmap.rules import make_finding
from remmap.scanners._mcp_monitor.probe import probe as run_live_probe
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    rel_target,
    safe_read_text,
    validate_public_url,
)


def _canonical_tool_hash(tool: dict[str, Any]) -> str:
    payload = {
        "name": tool.get("name", ""),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
        "annotations": tool.get("annotations", {}),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _extract_tools_map(doc: Any) -> dict[str, dict[str, Any]]:
    if isinstance(doc, dict):
        if isinstance(doc.get("tools"), list):
            return {
                str(t.get("name")): t
                for t in doc["tools"]
                if isinstance(t, dict) and t.get("name")
            }
        if isinstance(doc.get("result"), dict) and isinstance(doc["result"].get("tools"), list):
            return {
                str(t.get("name")): t
                for t in doc["result"]["tools"]
                if isinstance(t, dict) and t.get("name")
            }
    if isinstance(doc, list):
        return {
            str(t.get("name")): t
            for t in doc
            if isinstance(t, dict) and t.get("name")
        }
    return {}


def is_mcp_monitor_file(path: Path, text: str | None = None) -> bool:
    if path.suffix.lower() != ".json":
        return False
    name = path.name.lower()
    if "mcp-monitor" in name or "mcp_monitor" in name:
        return True
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    return '"baseline_tools"' in text and '"current_tools"' in text


def scan_mcp_monitor_snapshot(
    baseline: dict[str, Any] | str | Path,
    current: dict[str, Any] | str | Path,
    *,
    target_label: str = "mcp-monitor-diff",
) -> ScanResult:
    """Offline diff of a baseline MCP tool snapshot vs current tool definitions for drift & rug-pulls."""
    result = ScanResult(subcommand="mcp-monitor", target=target_label, scanners_run=["mcp_monitor"])

    def _load(src: dict[str, Any] | str | Path) -> Any:
        if isinstance(src, dict):
            return src
        p = Path(src)
        return json.loads(p.read_text(encoding="utf-8"))

    try:
        base_doc = _load(baseline)
        curr_doc = _load(current)
    except Exception as exc:
        result.errors.append(f"Failed to load MCP monitor snapshots: {exc}")
        return result

    base_tools = _extract_tools_map(base_doc)
    curr_tools = _extract_tools_map(curr_doc)
    result.files_scanned = 1

    added = sorted(set(curr_tools) - set(base_tools))
    removed = sorted(set(base_tools) - set(curr_tools))
    if added or removed:
        parts = []
        if added:
            parts.append(f"added={added}")
        if removed:
            parts.append(f"removed={removed}")
        result.findings.append(
            make_finding(
                "MMON003",
                target=target_label,
                line=1,
                message=f"MCP tool inventory drifted from approved baseline ({', '.join(parts)}).",
                evidence=", ".join(parts)[:300],
            )
        )

    for name in sorted(set(base_tools) & set(curr_tools)):
        bh = _canonical_tool_hash(base_tools[name])
        ch = _canonical_tool_hash(curr_tools[name])
        if bh != ch:
            result.findings.append(
                make_finding(
                    "MMON004",
                    target=target_label,
                    line=1,
                    message=f"MCP tool '{name}' definition/schema mutated since baseline (sha256 {bh[:12]} -> {ch[:12]}).",
                    evidence=f"tool={name} baseline={bh[:12]} current={ch[:12]}",
                )
            )

    result.findings = deduplicate_findings(result.findings)
    return result


def scan_mcp_monitor(target: str | Path) -> ScanResult:
    """Scan offline MCP monitor diff snapshots (JSON with baseline_tools & current_tools)."""
    root = Path(target)
    result = ScanResult(subcommand="mcp-monitor", target=str(target), scanners_run=["mcp_monitor"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    candidates: list[Path] = []
    if root.is_file():
        candidates = [root]
    else:
        for p in iter_files(root):
            txt = safe_read_text(p)
            if is_mcp_monitor_file(p, txt):
                candidates.append(p)

    for p in candidates:
        txt = safe_read_text(p)
        if not txt:
            continue
        try:
            doc = json.loads(txt)
        except Exception as exc:
            result.errors.append(f"{rel_target(p, root)}: invalid JSON: {exc}")
            continue
        if not isinstance(doc, dict) or "baseline_tools" not in doc or "current_tools" not in doc:
            continue
        sub = scan_mcp_monitor_snapshot(
            {"tools": doc["baseline_tools"]},
            {"tools": doc["current_tools"]},
            target_label=rel_target(p, root),
        )
        result.files_scanned += 1
        result.findings.extend(sub.findings)
        result.errors.extend(sub.errors)

    result.findings = deduplicate_findings(result.findings)
    return result


def scan_mcp_monitor_live(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    expected_tools: list[str] | None = None,
    max_latency_ms: float | None = None,
    timeout: float = 10.0,
    resolve_dns: bool = True,
) -> ScanResult:
    """Probe a live MCP endpoint with strict SSRF/Tailscale blocking and map failures to MMON001-MMON006."""
    result = ScanResult(subcommand="mcp-monitor", target=url, scanners_run=["mcp_monitor"])
    ok, reason = validate_public_url(url, resolve_dns=resolve_dns)
    if not ok:
        result.errors.append(f"Blocked unsafe target (SSRF protection): {reason}")
        return result

    target_spec: dict[str, Any] = {
        "name": url,
        "url": url,
        "headers": headers or {},
        "timeout": timeout,
        "allow_localhost": False,
    }
    if expected_tools:
        target_spec["expect_tools"] = list(expected_tools)
    if max_latency_ms is not None:
        target_spec["max_latency_ms"] = max_latency_ms

    try:
        report = run_live_probe(target_spec)
    except Exception as exc:
        result.errors.append(f"Live MCP monitor probe failed: {exc}")
        return result

    result.files_scanned = 1
    status = str(report.get("status") or "")
    for step in report.get("steps", []):
        if step.get("ok"):
            continue
        sname = str(step.get("name") or "")
        detail = str(step.get("detail") or sname)
        if sname in {"initialize", "initialized"}:
            rid = "MMON002"
        elif sname in {"tools/list", "expect_tools"}:
            rid = "MMON003"
        elif sname.startswith("call:") or sname == "assert":
            rid = "MMON005"
        else:
            rid = "MMON001"
        result.findings.append(
            make_finding(rid, target=url, line=1, message=detail, evidence=f"step={sname}"[:300])
        )
    if status == "degraded" or (
        max_latency_ms is not None and float(report.get("duration_ms") or 0) > max_latency_ms
    ):
        result.findings.append(
            make_finding(
                "MMON006",
                target=url,
                line=1,
                message=f"MCP monitor probe latency {report.get('duration_ms')}ms exceeded SLA {max_latency_ms}ms.",
                evidence=f"duration_ms={report.get('duration_ms')}",
            )
        )
    result.findings = deduplicate_findings(result.findings)
    return result
