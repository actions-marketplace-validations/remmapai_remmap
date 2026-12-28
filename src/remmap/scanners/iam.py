"""Cloud IAM Policy & RBAC Auditor (AWS, GCP, Azure — IAM001-IAM022)."""

from __future__ import annotations

from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.scanners._iam_audit.engine import audit_paths, discover_files
from remmap.scanners.common import deduplicate_findings, rel_target


def is_iam_file(path: Path, text: str | None = None) -> bool:
    """Return True if path looks like an AWS, GCP, or Azure IAM/RBAC policy file."""
    if path.suffix.lower() not in {".json", ".yaml", ".yml", ".tf"}:
        return False
    if text is None:
        return False
    head = text[:8192]
    if '"Statement"' in head and ('"Effect"' in head or '"Action"' in head or '"Principal"' in head):
        return True
    if '"bindings"' in head and '"members"' in head and '"role"' in head:
        return True
    if '"assignableScopes"' in head or '"AssignableScopes"' in head or ('"permissions"' in head and '"actions"' in head):
        return True
    if path.suffix.lower() == ".tf" and (
        "aws_iam_policy" in head
        or "aws_iam_role" in head
        or "google_project_iam" in head
        or "azurerm_role_definition" in head
    ):
        return True
    return False


def scan_iam(target: str | Path) -> ScanResult:
    """Audit AWS, GCP, and Azure IAM policy, trust, and RBAC files under target."""
    root = Path(target)
    result = ScanResult(subcommand="iam", target=str(target), scanners_run=["iam"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    report = audit_paths([str(root)])
    result.files_scanned = report.files_scanned
    for f in report.findings:
        if f.rule_id not in RULES:
            continue
        fpath = str(getattr(f, "path", getattr(f, "file", "")) or "")
        result.findings.append(
            make_finding(
                rule_id=f.rule_id,
                message=f.message,
                target=rel_target(Path(fpath), root) if fpath and Path(fpath).exists() else str(fpath),
                line=getattr(f, "line", 1) or 1,
                evidence=str(getattr(f, "resource", "") or "")[:200],
            )
        )
    result.findings = deduplicate_findings(result.findings)
    return result
