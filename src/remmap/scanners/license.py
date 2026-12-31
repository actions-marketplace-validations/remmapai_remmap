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


def _nearest_license(root: Path, target: str) -> str | None:
    if root.is_file():
        return None
    parts = Path(target).parts
    if not parts or Path(target).is_absolute() or ".." in parts:
        return None
    directory = root / Path(*parts[:-1])
    root_abs = root
    while True:
        try:
            for entry in sorted(directory.iterdir()):
                name = entry.name.lower()
                if (
                    name in ("license", "licence", "copying", "unlicense")
                    or name.startswith(("license.", "licence.", "copying.", "license-", "licence-"))
                ) and entry.is_file():
                    return entry.relative_to(root_abs).as_posix()
        except (OSError, ValueError):
            pass
        if directory == root_abs or directory == directory.parent:
            return None
        directory = directory.parent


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
        license_meta: dict = {}
        if f.rule_id == "LIC009" and has_root_license and any(t_norm.startswith(hd) for hd in _helper_dirs):
            sev_override = Severity.INFO
        if f.rule_id == "LIC009":
            _dirs = [x.lower() for x in Path(t_norm).parts[:-1]]
            _name = Path(t_norm).name.lower()
            _helper = any(x in ("examples", "example", "fixtures", "__fixtures__", "tests", "test", "__tests__", "samples", "testdata") for x in _dirs)
            _third_party_lock = _name in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock", "poetry.lock", "cargo.lock", "go.sum")
            if _helper and not _third_party_lock:
                inherited = _nearest_license(root, t_norm)
                if inherited:
                    sev_override = Severity.INFO
                    license_meta = {"inherited_license": inherited}
        result.findings.append(
            make_finding(
                rule_id=f.rule_id,
                message=f.message,
                target=t,
                line=int(getattr(f, "line", 1) or 1),
                evidence=evidence,
                severity=sev_override,
                metadata=license_meta,
            )
        )
    result.findings = deduplicate_findings(result.findings)
    return result
