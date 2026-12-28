"""Firewall & Packet Filter Security Auditor (iptables, nftables, pf, UFW, ASA, SRX, PAN-OS, FortiGate, Cloud — FW001-FW025)."""

from __future__ import annotations

from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.scanners._firewall_audit.engine import audit_file, collect_files
from remmap.scanners._firewall_audit.parsers_linux import detect_format
from remmap.scanners.common import deduplicate_findings, rel_target, safe_read_text

_FW_EXTS = {".rules", ".nft", ".conf", ".cfg", ".txt", ".pf", ".xml", ".json", ".tf"}
_FW_NAME_HINTS = ("iptables", "nftables", "firewall", "ufw", "pf.conf", "asa", "srx", "panos", "fortigate", "security-group")


def is_firewall_file(path: Path, text: str | None = None) -> bool:
    """Return True if path is a recognized firewall or packet-filter policy file."""
    name = path.name.lower()
    if path.suffix.lower() not in _FW_EXTS and not any(h in name for h in _FW_NAME_HINTS):
        return False
    body = text or ""
    if not body:
        return False
    try:
        fmt = detect_format(body, str(path))
    except Exception:
        return False
    if fmt == "unknown":
        return False
    # Avoid claiming generic Terraform or JSON files unless they clearly contain firewall/SG rules
    if fmt == "terraform" and not any(
        k in body for k in ("aws_security_group", "google_compute_firewall", "azurerm_network_security_group", "aws_network_acl")
    ):
        return False
    if fmt in {"aws", "azure", "gcp"} and path.suffix.lower() == ".json":
        if not any(k in body for k in ("IpPermissions", "SecurityGroups", "securityRules", "sourceRanges", "FirewallRules")):
            return False
    return True


def scan_firewall(target: str | Path) -> ScanResult:
    """Audit firewall policies across Linux, BSD, enterprise appliances, and cloud security groups."""
    root = Path(target)
    result = ScanResult(subcommand="firewall", target=str(target), scanners_run=["firewall"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    if root.is_file():
        files = [root]
    else:
        files = [fp for fp in collect_files([str(root)]) if is_firewall_file(fp, safe_read_text(fp))]
    for fpath in files:
        try:
            _fmt, findings = audit_file(fpath)
        except Exception as exc:
            result.errors.append(f"{rel_target(fpath, root)}: {exc}")
            continue
        result.files_scanned += 1
        t = rel_target(fpath, root)
        for item in findings:
            rid = str(getattr(item, "rule_id", ""))
            if rid not in RULES:
                continue
            msg = str(getattr(item, "message", ""))
            line = int(getattr(item, "line", 1) or 1)
            ev = str(getattr(item, "evidence", getattr(item, "raw", "")) or "")[:200]
            result.findings.append(
                make_finding(rule_id=rid, message=msg, target=t, line=line, evidence=ev)
            )
    result.findings = deduplicate_findings(result.findings)
    return result
