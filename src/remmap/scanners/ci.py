"""CI/CD Pipeline Security Auditor (GitHub Actions, GitLab CI, CircleCI, Azure, Bitbucket — CI001-CI036)."""

from __future__ import annotations

from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.scanners._ci_audit.engine import audit_paths, detect_platform
from remmap.scanners.common import deduplicate_findings, rel_target


def is_ci_file(path: Path, text: str | None = None) -> bool:
    """Return True if path is a supported CI/CD workflow or pipeline configuration."""
    if path.suffix.lower() not in {".yml", ".yaml"}:
        return False
    return detect_platform(str(path), text or "") is not None


def scan_ci(target: str | Path) -> ScanResult:
    """Audit CI/CD workflows (GitHub Actions, GitLab CI, CircleCI, Azure, Bitbucket)."""
    root = Path(target)
    result = ScanResult(subcommand="ci", target=str(target), scanners_run=["ci"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    report = audit_paths([str(root)])
    result.files_scanned = int(report.get("files_scanned", 0))
    for item in report.get("findings", []):
        if isinstance(item, dict):
            rid = str(item.get("rule_id", ""))
            fpath = str(item.get("file", ""))
            msg = str(item.get("message", ""))
            line = int(item.get("line") or 1)
            ev = str(item.get("evidence") or item.get("snippet") or "")[:200]
        else:
            rid = str(getattr(item, "rule_id", ""))
            fpath = str(getattr(item, "file", ""))
            msg = str(getattr(item, "message", ""))
            line = int(getattr(item, "line", 1) or 1)
            ev = str(getattr(item, "evidence", "") or "")[:200]
        if rid not in RULES:
            continue
        t = rel_target(Path(fpath), root) if fpath and Path(fpath).exists() else fpath
        result.findings.append(
            make_finding(
                rule_id=rid,
                message=msg,
                target=t,
                line=line,
                evidence=ev,
            )
        )
    result.findings = deduplicate_findings(result.findings)
    return result
