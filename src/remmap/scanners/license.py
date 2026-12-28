"""Open-Source License Compliance & SPDX Policy Auditor (LIC001-LIC019)."""

from __future__ import annotations

from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.scanners._license_audit.engine import audit_path
from remmap.scanners.common import deduplicate_findings, rel_target

_LICENSE_FILENAMES = {
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "cargo.toml",
    "cargo.lock",
    "go.mod",
    "composer.json",
    "composer.lock",
    "gemfile.lock",
    "pom.xml",
    "bom.json",
    "sbom.json",
    "cyclonedx.json",
    "spdx.json",
}


def is_license_file(path: Path, text: str | None = None) -> bool:
    """Return True if path is a supported package manifest, lockfile, or SBOM for license auditing."""
    name = path.name.lower()
    if name in _LICENSE_FILENAMES or name.endswith(".cdx.json") or name.endswith(".spdx.json"):
        return True
    return False


def scan_license(target: str | Path, *, policy: str = "commercial-safe") -> ScanResult:
    """Audit open-source licenses, SPDX expressions, and transitive copyleft propagation."""
    root = Path(target)
    result = ScanResult(subcommand="license", target=str(target), scanners_run=["license"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    res = audit_path(root, policy=policy)
    result.files_scanned = len(getattr(res, 'files', []) or [])
    from remmap.models import Severity

    has_root_license = root.is_dir() and any(
        (root / name).is_file()
        for name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "COPYING.md")
    )
    _helper_dirs = ("scripts/", "tools/", "examples/", "fixtures/", "test/", "tests/")

    for f in res.findings:
        if f.rule_id not in RULES:
            continue
        src_p = str(getattr(f, "target", "") or getattr(f, "source", "") or "")
        t = rel_target(Path(src_p), root) if src_p and Path(src_p).exists() else (src_p or str(target))
        t_norm = t.replace("\\", "/").lstrip("./")
        evidence = str(
            getattr(f, "license_expr", "")
            or getattr(f, "license_expression", "")
            or getattr(f, "component", "")
            or getattr(f, "package", "")
            or ""
        )[:200]
        sev_override = None
        if f.rule_id == "LIC009" and has_root_license and any(t_norm.startswith(hd) for hd in _helper_dirs):
            sev_override = Severity.INFO
        result.findings.append(
            make_finding(
                rule_id=f.rule_id,
                message=f.message,
                target=t,
                line=int(getattr(f, "line", 1) or 1),
                evidence=evidence,
                severity=sev_override,
            )
        )
    result.findings = deduplicate_findings(result.findings)
    return result
