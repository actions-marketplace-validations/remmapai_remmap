"""Dockerfile, Docker Compose & OCI Container Security Auditor (CTR001-CTR024)."""

from __future__ import annotations

from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.scanners._container_audit.engine import audit_paths, detect_file_type
from remmap.scanners.common import deduplicate_findings, rel_target


def is_container_file(path: Path, text: str | None = None) -> bool:
    """Return True if path is a Dockerfile, Containerfile, or Docker Compose file."""
    return detect_file_type(path) is not None


def scan_container(target: str | Path) -> ScanResult:
    """Audit Dockerfiles, Containerfiles, Docker Compose, and OCI image configs."""
    root = Path(target)
    result = ScanResult(subcommand="container", target=str(target), scanners_run=["container"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    res = audit_paths([str(root)])
    result.files_scanned = len(res.files_scanned)
    for f in res.findings:
        if f.rule_id not in RULES:
            continue
        t = rel_target(Path(f.file), root) if f.file and Path(f.file).exists() else str(f.file)
        result.findings.append(
            make_finding(
                rule_id=f.rule_id,
                message=f.message,
                target=t,
                line=int(getattr(f, "line", 1) or 1),
                evidence=str(getattr(f, "snippet", "") or "")[:200],
            )
        )
    result.findings = deduplicate_findings(result.findings)
    return result
