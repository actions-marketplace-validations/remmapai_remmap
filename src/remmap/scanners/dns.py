"""DNS Zone, BIND named.conf, Terraform DNS & Snapshot Security Auditor (DNS001-DNS024)."""

from __future__ import annotations

from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.scanners._dns_audit.engine import audit_paths, audit_records, detect_format, fetch_live_doh_records
from remmap.scanners.common import deduplicate_findings, rel_target
from remmap.scanners.site import validate_public_url

_DNS_EXTS = {".zone", ".db", ".dns", ".bind", ".conf", ".tf", ".json"}


def is_dns_file(path: Path, text: str | None = None) -> bool:
    """Return True if path is a BIND zone file, named.conf, Terraform DNS file, or DNS JSON snapshot."""
    name = path.name.lower()
    if path.suffix.lower() not in _DNS_EXTS and "named.conf" not in name:
        return False
    body = text or ""
    if not body:
        return False
    fmt = detect_format(path, body)
    if fmt == "unknown":
        return False
    if fmt == "terraform" and not any(
        k in body for k in ("aws_route53_record", "cloudflare_record", "cloudflare_dns_record", "google_dns_record_set", "azurerm_dns_")
    ):
        return False
    if fmt == "json" and '"records"' not in body and '"zone"' not in body:
        return False
    return True


def scan_dns(target: str | Path) -> ScanResult:
    """Audit DNS zone files, BIND named.conf, Terraform DNS, and DNS JSON snapshots offline."""
    root = Path(target)
    result = ScanResult(subcommand="dns", target=str(target), scanners_run=["dns"])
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
            ev = str(item.get("evidence") or item.get("record") or "")[:200]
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


def scan_dns_live(domain: str, *, resolve_dns: bool = True) -> ScanResult:
    """Audit a public domain's live DNS records via DoH with strict SSRF/private-IP/Tailscale blocking."""
    clean_domain = domain.strip().lower().rstrip(".")
    result = ScanResult(subcommand="dns", target=clean_domain, scanners_run=["dns"])
    ok, reason = validate_public_url(f"https://{clean_domain}", resolve_dns=resolve_dns)
    if not ok:
        result.errors.append(f"Blocked unsafe target (SSRF protection): {reason}")
        return result
    try:
        origin, records = fetch_live_doh_records(clean_domain)
    except Exception as exc:
        result.errors.append(f"Live DNS lookup failed: {exc}")
        return result
    result.files_scanned = 1
    for item in audit_records(origin, records, clean_domain):
        rid = str(getattr(item, "rule_id", ""))
        if rid not in RULES:
            continue
        result.findings.append(
            make_finding(
                rule_id=rid,
                message=str(getattr(item, "message", "")),
                target=clean_domain,
                line=int(getattr(item, "line", 1) or 1),
                evidence=str(getattr(item, "evidence", "") or "")[:200],
            )
        )
    result.findings = deduplicate_findings(result.findings)
    return result
