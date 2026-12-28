"""BGP Routing & RPKI ROA Security Auditor (FRR, BIRD, Cisco IOS/NX-OS, Arista EOS, JunOS — BGP001-BGP024)."""

from __future__ import annotations

from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.scanners._bgp_audit.engine import audit_paths, detect_platform
from remmap.scanners.common import deduplicate_findings, rel_target

_BGP_EXTS = {".conf", ".cfg", ".txt", ".junos", ".frr", ".bird", ".json"}


def is_bgp_file(path: Path, text: str | None = None) -> bool:
    """Return True if path is a BGP routing configuration or RPKI ROA JSON snapshot."""
    if path.suffix.lower() not in _BGP_EXTS:
        return False
    body = text or ""
    if not body:
        return False
    if path.suffix.lower() == ".json":
        if '"roas"' not in body or '"maxLength"' not in body:
            return False
    elif "router bgp" not in body.lower() and "protocol bgp" not in body.lower() and "protocols {" not in body.lower():
        return False
    return detect_platform(path, body) != "unknown"


def scan_bgp(target: str | Path) -> ScanResult:
    """Audit BGP routing configurations and RPKI ROA snapshots (BGP001-BGP024)."""
    root = Path(target)
    result = ScanResult(subcommand="bgp", target=str(target), scanners_run=["bgp"])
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
            make_finding(rule_id=rid, message=msg, target=t, line=line, evidence=ev)
        )
    result.findings = deduplicate_findings(result.findings)
    return result
