"""DNSSEC Chain, DANE/TLSA, CAA & Email Auth Auditor (DNSSEC001-DNSSEC016)."""

from __future__ import annotations

import json
from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.rules_wave2 import DNSSEC_STANDALONE_TO_FLAGSHIP
from remmap.scanners._dnssec_checker.audit import audit_file
from remmap.scanners._dnssec_checker.checks import collect_live, evaluate, live_lookup_factory
from remmap.scanners._dnssec_checker.doh import DohClient, normalize_domain, validate_resolver
from remmap.scanners.common import deduplicate_findings, iter_files, rel_target
from remmap.scanners.site import validate_public_url

DEFAULT_DOH_RESOLVER = "https://cloudflare-dns.com/dns-query"


def is_dnssec_file(path: Path, text: str | None = None) -> bool:
    """Return True if path is a DNSSEC JSON snapshot containing DNSKEY/DS/RRSIG records."""
    if path.suffix.lower() != ".json" or not text:
        return False
    low = text.lower()
    if not any(k in low for k in ('"dnskey"', '"rrsig"', '"tlsa"', '"dnssec"', '"nsec3param"')):
        return False
    try:
        doc = json.loads(text)
    except Exception:
        return False
    if not isinstance(doc, dict):
        return False
    return bool(doc.get("domain") and (doc.get("records") or doc.get("responses") or doc.get("answers")))


def _convert_dnssec_findings(findings: list, target: str, result: ScanResult) -> None:
    for item in findings:
        raw_id = str(getattr(item, "rule_id", ""))
        if raw_id == "DNS000":
            result.errors.append(str(getattr(item, "message", "DNSSEC input error")))
            continue
        rid = DNSSEC_STANDALONE_TO_FLAGSHIP.get(raw_id, raw_id)
        if rid not in RULES:
            continue
        result.findings.append(
            make_finding(
                rule_id=rid,
                message=str(getattr(item, "message", "")),
                target=target,
                line=int(getattr(item, "line", 1) or 1),
                evidence=str(getattr(item, "evidence", "") or "")[:200],
            )
        )


def scan_dnssec(target: str | Path) -> ScanResult:
    """Audit offline DNSSEC JSON snapshots or signed zone files (DNSSEC001-DNSSEC016)."""
    root = Path(target)
    result = ScanResult(subcommand="dnssec", target=str(target), scanners_run=["dnssec"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    paths = [root] if root.is_file() else [
        p for p in iter_files(root)
        if p.suffix.lower() in {".json", ".zone", ".db"}
    ]
    for p in paths:
        if p.suffix.lower() == ".json":
            try:
                txt = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if root.is_dir() and not is_dnssec_file(p, txt):
                continue
        try:
            _domain, findings, _meta = audit_file(str(p))
        except Exception as exc:
            result.errors.append(f"{rel_target(p, root)}: {exc}")
            continue
        result.files_scanned += 1
        _convert_dnssec_findings(findings, rel_target(p, root), result)
    result.findings = deduplicate_findings(result.findings)
    return result


def scan_dnssec_live(
    domain: str,
    *,
    resolver: str = DEFAULT_DOH_RESOLVER,
    dane_port: int | None = None,
    resolve_dns: bool = True,
) -> ScanResult:
    """Run live DNSSEC/CAA/TLSA/SPF/DMARC/MTA-STS checks via DoH with strict SSRF/Tailscale blocking."""
    result = ScanResult(subcommand="dnssec", target=domain, scanners_run=["dnssec"])
    try:
        clean_domain = normalize_domain(domain)
    except Exception as exc:
        result.errors.append(f"Invalid domain: {exc}")
        return result

    ok_dom, reason_dom = validate_public_url(f"https://{clean_domain}", resolve_dns=resolve_dns)
    if not ok_dom:
        result.errors.append(f"Blocked unsafe target (SSRF protection): {reason_dom}")
        return result

    ok_res, reason_res = validate_public_url(resolver, resolve_dns=resolve_dns)
    if not ok_res:
        result.errors.append(f"Blocked unsafe DoH resolver (SSRF protection): {reason_res}")
        return result

    try:
        safe_resolver = validate_resolver(resolver)
        client = DohClient(resolver=safe_resolver)
        lookup = live_lookup_factory(client)
        snapshot = collect_live(clean_domain, lookup, dane_port=dane_port)
        findings, _summary = evaluate(clean_domain, snapshot, dane_port=dane_port)
    except Exception as exc:
        result.errors.append(f"Live DNSSEC check failed: {exc}")
        return result

    result.files_scanned = 1
    _convert_dnssec_findings(findings, clean_domain, result)
    result.findings = deduplicate_findings(result.findings)
    return result
