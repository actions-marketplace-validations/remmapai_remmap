"""Wave 2 deep rule parity definitions (BGP, NetConfig, Firewall, DNS, DMARC, DNSSEC, TLS, RPKI)."""

from __future__ import annotations

from typing import Any

from remmap.models import RuleMetadata, Severity

# Standalone remmap-netconfig-audit rules mapped onto flagship NET* IDs.
# Existing flagship NET001-NET008 are preserved untouched; overlapping standalone rules
# map onto NET001-NET008, and the 22 additional standalone rules map to NET009-NET030.
NETCONFIG_OVERLAP_TO_FLAGSHIP: dict[str, str] = {
    "NET001": "NET001",  # Telnet -> Insecure Cleartext Management Protocol
    "NET003": "NET002",  # SNMPv1/v2c -> Weak or Default SNMP Community String
    "NET004": "NET003",  # Plaintext/weak password -> Cleartext or Type-7 Password
    "NET007": "NET006",  # BGP neighbor without MD5/TCP-AO -> BGP Missing Peer Auth
    "NET008": "NET007",  # BGP neighbor without max-prefix -> BGP Missing Prefix-Limit
    "NET012": "NET008",  # No remote syslog server -> Missing Remote Syslog Auditing
}

NETCONFIG_NEW_TO_FLAGSHIP: dict[str, str] = {
    "NET002": "NET009",
    "NET005": "NET010",
    "NET006": "NET011",
    "NET009": "NET012",
    "NET010": "NET013",
    "NET011": "NET014",
    "NET013": "NET015",
    "NET014": "NET016",
    "NET015": "NET017",
    "NET016": "NET018",
    "NET017": "NET019",
    "NET018": "NET020",
    "NET019": "NET021",
    "NET020": "NET022",
    "NET021": "NET023",
    "NET022": "NET024",
    "NET023": "NET025",
    "NET024": "NET026",
    "NET025": "NET027",
    "NET026": "NET028",
    "NET027": "NET029",
    "NET028": "NET030",
}

NETCONFIG_STANDALONE_TO_FLAGSHIP: dict[str, str] = {
    **NETCONFIG_OVERLAP_TO_FLAGSHIP,
    **NETCONFIG_NEW_TO_FLAGSHIP,
}

# Standalone remmap-dnssec-checker uses DNS001-DNS016 which collides with remmap-dns-audit.
# Map cleanly to DNSSEC001-DNSSEC016 (DNS000 input error is surfaced via ScanResult.errors).
DNSSEC_STANDALONE_TO_FLAGSHIP: dict[str, str] = {
    f"DNS{i:03d}": f"DNSSEC{i:03d}" for i in range(1, 17)
}


def _norm_severity(raw: Any) -> Severity:
    val = str(getattr(raw, "value", raw) or "medium").strip().lower()
    mapping = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "error": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "warning": Severity.MEDIUM,
        "warn": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFO,
        "note": Severity.INFO,
    }
    return mapping.get(val, Severity.MEDIUM)


def _get(obj: Any, *keys: str, default: Any = None) -> Any:
    for k in keys:
        if isinstance(obj, dict):
            val = obj.get(k)
        else:
            val = getattr(obj, k, None)
        if val is not None and val != "":
            return val
    return default


def _norm_cwe(obj: Any) -> tuple[str, ...]:
    cwe = _get(obj, "cwe")
    if not cwe:
        return ()
    if isinstance(cwe, str):
        return (cwe,) if cwe.strip() else ()
    return tuple(str(x) for x in cwe if x)


def _iter_rules(rules_obj: Any):
    if isinstance(rules_obj, dict):
        for rid, r in sorted(rules_obj.items()):
            yield str(rid), r
    else:
        for r in rules_obj:
            rid = str(getattr(r, "id", getattr(r, "rule_id", "")))
            if rid:
                yield rid, r


def _build_wave2_rules() -> dict[str, RuleMetadata]:
    out: dict[str, RuleMetadata] = {}

    def _add(rule_id: str, scanner: str, r: Any) -> None:
        title = str(_get(r, "title", "name", default=rule_id))
        desc = str(_get(r, "description", "help", "summary", default=title))
        rem = str(
            _get(
                r,
                "remediation",
                "recommendation",
                "fix",
                "help",
                default="Review and remediate per network security best practices.",
            )
        )
        out[rule_id] = RuleMetadata(
            rule_id=rule_id,
            scanner=scanner,
            title=title,
            description=desc,
            severity=_norm_severity(_get(r, "severity", default="medium")),
            remediation=rem,
            cwe=_norm_cwe(r),
        )

    # 1. BGP Audit (24 rules: BGP001-BGP024)
    from remmap.scanners._bgp_audit.rules import RULES as BGP_RULES
    for rid, r in _iter_rules(BGP_RULES):
        _add(rid, "bgp", r)

    # 2. NetConfig Audit (22 additional rules: NET009-NET030; NET001-NET008 preserved in flagship)
    from remmap.scanners._netconfig_audit.rules import RULES as NETCFG_RULES
    netcfg_map = dict(_iter_rules(NETCFG_RULES))
    for old_id, new_id in sorted(NETCONFIG_NEW_TO_FLAGSHIP.items(), key=lambda kv: kv[1]):
        if old_id in netcfg_map:
            _add(new_id, "network", netcfg_map[old_id])

    # 3. Firewall Audit (25 rules: FW001-FW025)
    from remmap.scanners._firewall_audit.rules import RULES as FW_RULES
    for rid, r in _iter_rules(FW_RULES):
        _add(rid, "firewall", r)

    # 4. DNS Audit (24 rules: DNS001-DNS024)
    from remmap.scanners._dns_audit.rules import RULES as DNS_RULES
    for rid, r in _iter_rules(DNS_RULES):
        _add(rid, "dns", r)

    # 5. DMARC Report deep parity (30 rules: DMARC001-DMARC030; DMR001-DMR005 preserved)
    from remmap.scanners._dmarc_report.rules import RULES as DMARC_RULES
    for rid, r in _iter_rules(DMARC_RULES):
        _add(rid, "dmarc", r)

    # 6. DNSSEC Checker (16 rules: DNSSEC001-DNSSEC016)
    from remmap.scanners._dnssec_checker.rules import RULES as DNSSEC_RULES
    dnssec_map = dict(_iter_rules(DNSSEC_RULES))
    for old_id, new_id in sorted(DNSSEC_STANDALONE_TO_FLAGSHIP.items(), key=lambda kv: kv[1]):
        if old_id in dnssec_map:
            _add(new_id, "dnssec", dnssec_map[old_id])

    # 7. TLS Audit (30 rules: TLS001-TLS030)
    from remmap.scanners._tls_audit.rules import RULES as TLS_RULES
    for rid, r in _iter_rules(TLS_RULES):
        _add(rid, "tls", r)

    # 8. RPKI Check (9 rules: RPKI001-RPKI009; RPKI000 input error reported in ScanResult.errors)
    from remmap.scanners._rpki_check.rules import RULES as RPKI_RULES
    for rid, r in _iter_rules(RPKI_RULES):
        if rid == "RPKI000":
            continue
        _add(rid, "rpki", r)

    return out


WAVE2_RULES: dict[str, RuleMetadata] = _build_wave2_rules()
