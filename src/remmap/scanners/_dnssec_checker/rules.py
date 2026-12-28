"""Rule catalog for remmap-dnssec-checker."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

SEVERITIES = ["error", "warning", "info"]
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}  # lower rank = more severe


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    help: str
    category: str


RULES: dict[str, Rule] = {
    r.id: r
    for r in [
        Rule("DNS001", "warning", "Authenticated Data (AD) flag not set",
             "The validating resolver did not set the AD flag on the DNSKEY answer, so the answer was not authenticated with DNSSEC. "
             "Sign the zone and publish a DS record at the parent, or check that the DS matches the current KSK.", "dnssec"),
        Rule("DNS002", "warning", "No DS record at the parent",
             "No DS record was found for the domain at its parent zone, so there is no chain of trust from the parent. "
             "After signing the zone, publish the DS record through the registrar.", "dnssec"),
        Rule("DNS003", "warning", "No DNSKEY records",
             "The domain publishes no DNSKEY records, so the zone is not signed with DNSSEC.", "dnssec"),
        Rule("DNS004", "warning", "Weak or deprecated DNSSEC algorithm",
             "A DNSKEY or DS uses a deprecated or weak algorithm (RSAMD5, DSA, RSASHA1, DSA-NSEC3-SHA1, RSASHA1-NSEC3-SHA1) "
             "or an RSA key shorter than 2048 bits. Roll over to ECDSA P-256 (13), ECDSA P-384 (14), Ed25519 (15) or RSA-SHA256 (8) with at least 2048 bits.", "dnssec"),
        Rule("DNS005", "error", "RRSIG signature expired or not yet valid",
             "An RRSIG expiration time is in the past (or its inception time is in the future). Validating resolvers treat the zone as bogus. "
             "Re-sign the zone and check automated re-signing.", "dnssec"),
        Rule("DNS006", "warning", "RRSIG signature expires soon",
             "An RRSIG expires within the warning window (72 hours by default). Make sure re-signing runs before the signature expires.", "dnssec"),
        Rule("DNS007", "error", "DNSSEC validation failure (bogus)",
             "The validating resolver returned SERVFAIL with validation enabled but answered when checking was disabled (CD=1), "
             "which indicates a broken chain of trust (bogus DNSSEC). Check DS, DNSKEY and signature consistency.", "dnssec"),
        Rule("DNS008", "info", "NSEC3 iterations above zero",
             "RFC 9276 recommends NSEC3 iterations of 0; higher values add cost for resolvers without improving security.", "dnssec"),
        Rule("DNS009", "info", "No CAA records",
             "No CAA records were found. CAA lets the domain owner restrict which certificate authorities may issue certificates.", "transport"),
        Rule("DNS010", "warning", "CAA policy hygiene issue",
             "CAA records exist but have no issue or issuewild property, use an unknown critical property, or contain a malformed value.", "transport"),
        Rule("DNS011", "info", "No TLSA (DANE) record",
             "No TLSA record was found at _<port>._tcp.<domain>. DANE lets clients pin the service certificate or its CA through DNSSEC.", "transport"),
        Rule("DNS012", "warning", "TLSA record syntax or usage issue",
             "A TLSA record has an invalid certificate usage, selector or matching type, a digest of the wrong length, "
             "or relies on DANE without a DNSSEC chain of trust.", "transport"),
        Rule("DNS013", "warning", "SPF record missing or invalid",
             "No SPF (v=spf1) TXT record was found, more than one SPF record exists, or the record has a syntax problem.", "email"),
        Rule("DNS014", "warning", "SPF policy too permissive or exceeds lookup limit",
             "SPF ends in +all or ?all (any sender passes or is neutral), has no all mechanism, uses the deprecated ptr mechanism, "
             "or needs more than 10 DNS lookups (which causes permerror).", "email"),
        Rule("DNS015", "warning", "DMARC missing or not enforcing",
             "No DMARC record was found at _dmarc.<domain>, the record is invalid, or the policy is p=none (monitoring only).", "email"),
        Rule("DNS016", "info", "No MTA-STS policy record",
             "No MTA-STS TXT record (v=STSv1) was found at _mta-sts.<domain>. MTA-STS lets senders require TLS for inbound mail.", "email"),
        Rule("DNS000", "error", "Input could not be checked",
             "The domain was rejected, the resolvers could not be reached, or the input file could not be parsed.", "input"),
    ]
}


@dataclass
class Finding:
    rule_id: str
    path: str
    message: str = ""
    line: int | None = None
    severity_override: str | None = None

    @property
    def severity(self) -> str:
        return self.severity_override or RULES[self.rule_id].severity

    @property
    def title(self) -> str:
        return RULES[self.rule_id].title

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"rule_id": self.rule_id, "severity": self.severity, "title": self.title, "path": self.path}
        if self.line:
            d["line"] = self.line
        d["message"] = self.message
        return d


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.path, SEVERITY_RANK[f.severity], f.rule_id, f.message))


def meets_threshold(findings: list[Finding], fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return False
    limit = SEVERITY_RANK[fail_on]
    return any(SEVERITY_RANK[f.severity] <= limit for f in findings)
