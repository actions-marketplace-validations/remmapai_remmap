"""Safe Read-Only First-Responder Cyber Triage Snapshot & Checklist Validator (TRI001 - TRI018)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from remmap.models import Finding, ScanResult, Severity
from remmap.rules import RULES, make_finding
from remmap.scanners._triage_pack import checklists as _tri_checklists
from remmap.scanners._triage_pack import engine as _tri_engine
from remmap.scanners.common import deduplicate_findings

_SNAPSHOT_MARKERS = {"ps.txt", "listeners.txt", "crontab.txt", "bash_history.txt", "manifest.sha256"}


def is_triage_snapshot(path: Path) -> bool:
    """Return True if path is a directory containing at least 2 read-only triage snapshot artifacts."""
    if not path.is_dir():
        return False
    names = {p.name.lower() for p in path.iterdir() if p.is_file()}
    return len(names & _SNAPSHOT_MARKERS) >= 2


def scan_triage(
    target: str | Path,
    *,
    ioc_paths: list[str] | None = None,
) -> ScanResult:
    root = Path(target)
    result = ScanResult(subcommand="triage", target=str(target))
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    try:
        report = _tri_engine.analyze_snapshot(str(root), ioc_paths=ioc_paths or ())
    except Exception as exc:
        result.errors.append(f"Triage analysis failed: {exc}")
        return result

    result.files_scanned = int(report.get("files_scanned", 0) or len(report.get("artifacts", [])) or 1)
    findings: list[Finding] = []
    for f in report.get("findings", []):
        rid = f.rule_id if hasattr(f, "rule_id") else str(f.get("rule_id", ""))
        if rid not in RULES:
            continue
        raw_sev = str(f.severity if hasattr(f, "severity") else f.get("severity", "medium")).lower()
        sev = (
            Severity.CRITICAL if raw_sev == "critical"
            else Severity.HIGH if raw_sev in ("error", "high")
            else Severity.MEDIUM if raw_sev in ("warning", "medium")
            else Severity.LOW if raw_sev == "low"
            else Severity.INFO
        )
        src_file = getattr(f, "artifact", None) or getattr(f, "file", None) or (f.get("artifact") or f.get("file") if isinstance(f, dict) else str(target))
        line = int((f.line if hasattr(f, "line") else f.get("line", 1)) or 1)
        msg = f.message if hasattr(f, "message") else str(f.get("message", ""))
        ev = f.evidence if hasattr(f, "evidence") else str(f.get("evidence", ""))
        findings.append(
            make_finding(
                rid,
                target=str(src_file),
                line=max(1, line),
                message=msg,
                severity=sev,
                evidence=str(ev)[:200],
            )
        )
    result.findings = deduplicate_findings(findings)
    return result


def list_triage_checklists() -> list[dict[str, Any]]:
    out = []
    for key, val in sorted(_tri_checklists.CHECKLISTS.items()):
        out.append({"name": key, "title": val.get("title", key), "steps": len(val.get("steps", []))})
    return out


def render_triage_checklist(name: str, fmt: str = "text") -> str:
    return _tri_checklists.format_checklist(name, fmt=fmt)
