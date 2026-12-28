"""DNSSEC, DANE/TLSA, CAA and email-authentication checks over collected DNS responses."""

from __future__ import annotations

import base64
import calendar
import datetime as dt
import re
import time
from typing import Any, Callable

from .doh import DohClient, ResolverError, TargetRejected, answers, normalize_domain, rrsigs, txt_strings
from .rules import Finding

WEAK_ALGORITHMS = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1"}
RSA_ALGORITHMS = {5, 7, 8, 10}
KNOWN_ALGORITHMS = {1, 3, 5, 6, 7, 8, 10, 12, 13, 14, 15, 16, 17, 253, 254}
DEFAULT_WARN_HOURS = 72
SPF_LOOKUP_LIMIT = 10
MAX_SPF_QUERIES = 40

Lookup = Callable[[str], list[str] | None]


def parse_sig_time(value: str) -> int | None:
    """RRSIG times are Unix seconds in DoH JSON and YYYYMMDDHHMMSS in zone files."""
    value = value.strip()
    if re.fullmatch(r"\d{14}", value):
        try:
            t = dt.datetime.strptime(value, "%Y%m%d%H%M%S")
        except ValueError:
            return None
        return calendar.timegm(t.timetuple())
    if re.fullmatch(r"\d{1,10}", value):
        return int(value)
    return None


def parse_rrsig(data: str) -> dict[str, Any] | None:
    p = data.split()
    if len(p) < 9:
        return None
    try:
        alg = int(p[1])
    except ValueError:
        return None
    return {
        "covered": p[0].upper(),
        "algorithm": alg,
        "expiration": parse_sig_time(p[4]),
        "inception": parse_sig_time(p[5]),
        "key_tag": p[6],
        "signer": p[7],
    }


def parse_dnskey(data: str) -> dict[str, Any] | None:
    p = data.split(None, 3)
    if len(p) < 3:
        return None
    try:
        flags, protocol, alg = int(p[0]), int(p[1]), int(p[2])
    except ValueError:
        return None
    key = "".join(p[3].split()) if len(p) > 3 else ""
    return {"flags": flags, "protocol": protocol, "algorithm": alg, "key": key}


def rsa_key_bits(b64: str) -> int | None:
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=False)
    except Exception:
        return None
    if not raw:
        return None
    if raw[0] == 0:
        if len(raw) < 3:
            return None
        exp_len = int.from_bytes(raw[1:3], "big")
        mod = raw[3 + exp_len:]
    else:
        exp_len = raw[0]
        mod = raw[1 + exp_len:]
    return len(mod.lstrip(b"\x00")) * 8


def parse_ds(data: str) -> dict[str, Any] | None:
    p = data.split()
    if len(p) < 4:
        return None
    try:
        return {"key_tag": int(p[0]), "algorithm": int(p[1]), "digest_type": int(p[2]), "digest": "".join(p[3:])}
    except ValueError:
        return None


def _status(resp: dict[str, Any] | None) -> int | None:
    if not resp:
        return None
    try:
        return int(resp.get("Status"))
    except (TypeError, ValueError):
        return None


def check_dnssec(domain: str, snap: dict[str, Any], now: float, warn_hours: float) -> list[Finding]:
    out: list[Finding] = []
    dnskey_resp = snap.get("dnskey")
    ds_resp = snap.get("ds")
    soa = snap.get("soa")
    soa_cd = snap.get("soa_cd")

    st, st_cd = _status(soa), _status(soa_cd)
    bogus = False
    if st == 2 and st_cd is not None and st_cd != 2:
        bogus = True
        out.append(Finding("DNS007", domain, "Validating lookup returned SERVFAIL but the CD=1 lookup succeeded: the DNSSEC chain of trust is broken (bogus)."))
    elif st == 2 and st_cd == 2:
        out.append(Finding("DNS000", domain, "Resolvers returned SERVFAIL both with and without DNSSEC checking; the domain could not be evaluated.", severity_override="warning"))

    keys = [k for k in (parse_dnskey(str(r.get("data", ""))) for r in answers(dnskey_resp, "DNSKEY", domain)) if k]
    ds_records = [d for d in (parse_ds(str(r.get("data", ""))) for r in answers(ds_resp, "DS", domain)) if d]
    signed = bool(keys)

    ad = bool((dnskey_resp or {}).get("AD")) or bool((soa or {}).get("AD"))
    if signed and not ad and not bogus:
        out.append(Finding("DNS001", domain, "DNSKEY records exist but the resolver did not set the AD flag; the zone is signed but not authenticated (missing or mismatched DS at the parent, or validation failure)."))
    elif not signed and not ad and ds_records and not bogus:
        out.append(Finding("DNS001", domain, "A DS record exists at the parent but the resolver did not set the AD flag."))

    if not ds_records:
        if signed:
            out.append(Finding("DNS002", domain, "The zone has DNSKEY records but no DS record at the parent, so the chain of trust is incomplete."))
        else:
            out.append(Finding("DNS002", domain, "No DS record found at the parent zone.", severity_override="info"))
    if not signed:
        out.append(Finding("DNS003", domain, "No DNSKEY records found; the zone is not signed with DNSSEC." if not ds_records else "A DS record exists at the parent but the zone publishes no DNSKEY records."))

    for k in keys:
        alg = k["algorithm"]
        if alg in WEAK_ALGORITHMS:
            out.append(Finding("DNS004", domain, "DNSKEY uses deprecated algorithm " + str(alg) + " (" + WEAK_ALGORITHMS[alg] + ")."))
        elif alg not in KNOWN_ALGORITHMS:
            out.append(Finding("DNS004", domain, "DNSKEY uses unassigned or reserved algorithm " + str(alg) + ".", severity_override="info"))
        if alg in RSA_ALGORITHMS:
            bits = rsa_key_bits(k["key"])
            if bits is not None and bits < 2048:
                out.append(Finding("DNS004", domain, "RSA DNSKEY is " + str(bits) + " bits; use at least 2048 bits."))
        if k["protocol"] != 3:
            out.append(Finding("DNS004", domain, "DNSKEY protocol field is " + str(k["protocol"]) + " (must be 3)."))
    for d in ds_records:
        if d["algorithm"] in WEAK_ALGORITHMS:
            out.append(Finding("DNS004", domain, "DS uses deprecated algorithm " + str(d["algorithm"]) + " (" + WEAK_ALGORITHMS[d["algorithm"]] + ")."))
        if d["digest_type"] == 1:
            out.append(Finding("DNS004", domain, "DS uses the SHA-1 digest type (1); publish a SHA-256 (2) DS."))

    sigs: list[dict[str, Any]] = []
    seen = set()
    for resp in (dnskey_resp, soa, snap.get("txt"), ds_resp):
        for rr in rrsigs(resp):
            key = (str(rr.get("name", "")).lower(), str(rr.get("data", "")))
            if key in seen:
                continue
            seen.add(key)
            sig = parse_rrsig(str(rr.get("data", "")))
            if sig:
                sig["owner"] = str(rr.get("name", "")).rstrip(".")
                sigs.append(sig)
    if signed and not sigs:
        out.append(Finding("DNS005", domain, "DNSKEY records are present but no RRSIG signatures were returned.", severity_override="warning"))
    window = warn_hours * 3600
    for s in sigs:
        label = "RRSIG(" + s["covered"] + ") at " + (s["owner"] or domain)
        exp, inc = s["expiration"], s["inception"]
        if exp is None:
            out.append(Finding("DNS005", domain, label + " has an unparseable expiration time.", severity_override="warning"))
            continue
        if exp < now:
            hours = (now - exp) / 3600
            out.append(Finding("DNS005", domain, label + " expired " + _fmt_hours(hours) + " ago (" + _fmt_time(exp) + ")."))
        elif inc is not None and inc > now + 300:
            out.append(Finding("DNS005", domain, label + " is not valid until " + _fmt_time(inc) + "."))
        elif exp - now < window:
            out.append(Finding("DNS006", domain, label + " expires in " + _fmt_hours((exp - now) / 3600) + " (" + _fmt_time(exp) + "); re-sign before then."))
        if s["algorithm"] in WEAK_ALGORITHMS:
            out.append(Finding("DNS004", domain, label + " uses deprecated algorithm " + str(s["algorithm"]) + " (" + WEAK_ALGORITHMS[s["algorithm"]] + ")."))

    for rr in answers(snap.get("nsec3param"), "NSEC3PARAM", domain):
        p = str(rr.get("data", "")).split()
        if len(p) >= 3 and p[2].isdigit() and int(p[2]) > 0:
            out.append(Finding("DNS008", domain, "NSEC3PARAM iterations = " + p[2] + "; RFC 9276 recommends 0."))
    return out


def _fmt_hours(h: float) -> str:
    if h < 48:
        return str(int(round(h))) + "h"
    return str(int(round(h / 24))) + "d"


def _fmt_time(ts: int) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def parse_caa(data: str) -> tuple[int, str, str] | None:
    m = re.match(r'\s*(\d+)\s+([A-Za-z0-9]+)\s+(.*)$', data.strip())
    if not m:
        return None
    value = m.group(3).strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1]
    return int(m.group(1)), m.group(2).lower(), value


def check_caa(domain: str, snap: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    records = answers(snap.get("caa"), "CAA", domain)
    if not records:
        return [Finding("DNS009", domain, "No CAA records found; any certificate authority may issue certificates for this domain.")]
    parsed = []
    for rr in records:
        c = parse_caa(str(rr.get("data", "")))
        if c is None:
            out.append(Finding("DNS010", domain, "CAA record could not be parsed: " + str(rr.get("data", ""))[:120]))
        else:
            parsed.append(c)
    tags = {c[1] for c in parsed}
    if parsed and not ({"issue", "issuewild", "issuemail"} & tags):
        out.append(Finding("DNS010", domain, "CAA records exist but none has an issue, issuewild or issuemail property."))
    for flags, tag, value in parsed:
        if tag in {"issue", "issuewild", "issuemail"}:
            issuer = value.split(";", 1)[0].strip()
            if value.strip() != ";" and not issuer:
                out.append(Finding("DNS010", domain, "CAA " + tag + " property has an empty issuer."))
        if flags & 128 and tag not in {"issue", "issuewild", "iodef", "issuemail", "contactemail", "contactphone"}:
            out.append(Finding("DNS010", domain, "CAA property " + tag + " is marked critical but is not a known property; compliant CAs must refuse issuance."))
    return out


def parse_tlsa(data: str) -> tuple[int, int, int, str] | None:
    p = data.split(None, 3)
    if len(p) < 4:
        return None
    try:
        return int(p[0]), int(p[1]), int(p[2]), "".join(p[3].split())
    except ValueError:
        return None


def check_tlsa(domain: str, snap: dict[str, Any], port: int) -> list[Finding]:
    out: list[Finding] = []
    owner = "_" + str(port) + "._tcp." + domain
    records = answers(snap.get("tlsa"), "TLSA", owner)
    if not records:
        return [Finding("DNS011", owner, "No TLSA record found at " + owner + ".")]
    if not (snap.get("tlsa") or {}).get("AD"):
        out.append(Finding("DNS012", owner, "TLSA records were returned without the AD flag; DANE requires DNSSEC-validated answers."))
    for rr in records:
        t = parse_tlsa(str(rr.get("data", "")))
        if t is None:
            out.append(Finding("DNS012", owner, "TLSA record could not be parsed.", severity_override="error"))
            continue
        usage, selector, matching, assoc = t
        problems = []
        if usage not in (0, 1, 2, 3):
            problems.append("certificate usage " + str(usage) + " is invalid (0-3)")
        if selector not in (0, 1):
            problems.append("selector " + str(selector) + " is invalid (0-1)")
        if matching not in (0, 1, 2):
            problems.append("matching type " + str(matching) + " is invalid (0-2)")
        if not re.fullmatch(r"[0-9A-Fa-f]+", assoc or "") or len(assoc) % 2:
            problems.append("certificate association data is not valid hex")
        elif matching == 1 and len(assoc) != 64:
            problems.append("SHA-256 association data must be 64 hex characters, got " + str(len(assoc)))
        elif matching == 2 and len(assoc) != 128:
            problems.append("SHA-512 association data must be 128 hex characters, got " + str(len(assoc)))
        if problems:
            out.append(Finding("DNS012", owner, "TLSA " + str(usage) + " " + str(selector) + " " + str(matching) + ": " + "; ".join(problems) + ".", severity_override="error"))
        elif matching == 0:
            out.append(Finding("DNS012", owner, "TLSA uses matching type 0 (full certificate); SHA-256 (1) keeps records small and is recommended."))
    return out


def _txt_values(resp: dict[str, Any] | None, name: str | None = None) -> list[str]:
    return [txt_strings(str(rr.get("data", ""))) for rr in answers(resp, "TXT", name)]


def spf_records(values: list[str]) -> list[str]:
    return [v for v in values if v.strip().lower() == "v=spf1" or v.strip().lower().startswith("v=spf1 ")]


def spf_lookup_terms(record: str) -> tuple[list[tuple[str, str]], str | None, list[str]]:
    """Return (lookup terms as (kind, target)), the all qualifier, and syntax notes."""
    terms: list[tuple[str, str]] = []
    all_qual: str | None = None
    notes: list[str] = []
    for term in record.split()[1:]:
        low = term.lower()
        if "=" in low and not low.startswith(("exists:", "redirect=", "exp=")):
            if low.startswith("redirect="):
                pass
            continue
        if low.startswith("redirect="):
            terms.append(("redirect", term.split("=", 1)[1]))
            continue
        if low.startswith("exp="):
            continue
        qual = ""
        if low[:1] in "+-~?":
            qual, low = low[0], low[1:]
        if low == "all":
            all_qual = qual or "+"
            continue
        if low == "ptr" or low.startswith("ptr:"):
            notes.append("ptr")
            terms.append(("ptr", ""))
            continue
        for mech in ("include:", "exists:", "a:", "mx:"):
            if low.startswith(mech):
                terms.append((mech[:-1], term.split(":", 1)[1] if ":" in term else ""))
                break
        else:
            if low in ("a", "mx") or low.startswith(("a/", "mx/")):
                terms.append((low.split("/")[0], ""))
    return terms, all_qual, notes


def count_spf_lookups(record: str, lookup: Lookup | None, depth: int = 0, budget: list[int] | None = None) -> int:
    budget = budget if budget is not None else [MAX_SPF_QUERIES]
    terms, _, _ = spf_lookup_terms(record)
    count = 0
    for kind, target in terms:
        count += 1
        if kind in ("include", "redirect") and lookup and target and depth < 10 and budget[0] > 0:
            budget[0] -= 1
            nested = lookup(target.rstrip(".").lower())
            if nested:
                recs = spf_records(nested)
                if recs:
                    count += count_spf_lookups(recs[0], lookup, depth + 1, budget)
        if count > SPF_LOOKUP_LIMIT + 5:
            break
    return count


def check_spf(domain: str, snap: dict[str, Any], lookup: Lookup | None) -> list[Finding]:
    out: list[Finding] = []
    recs = spf_records(_txt_values(snap.get("txt"), domain))
    if not recs:
        return [Finding("DNS013", domain, "No SPF (v=spf1) TXT record found.")]
    if len(recs) > 1:
        out.append(Finding("DNS013", domain, str(len(recs)) + " SPF records found; RFC 7208 requires exactly one (multiple records cause permerror).", severity_override="error"))
    record = recs[0]
    _, all_qual, notes = spf_lookup_terms(record)
    if all_qual == "+":
        out.append(Finding("DNS014", domain, "SPF ends in +all, which authorizes every sender.", severity_override="error"))
    elif all_qual == "?":
        out.append(Finding("DNS014", domain, "SPF ends in ?all (neutral), which gives receivers no guidance."))
    elif all_qual is None and "redirect=" not in record.lower():
        out.append(Finding("DNS014", domain, "SPF record has no all mechanism and no redirect, so unlisted senders are neutral."))
    if "ptr" in notes:
        out.append(Finding("DNS014", domain, "SPF uses the deprecated ptr mechanism (RFC 7208 recommends against it)."))
    n = count_spf_lookups(record, lookup)
    if n > SPF_LOOKUP_LIMIT:
        out.append(Finding("DNS014", domain, "SPF requires " + str(n) + " DNS lookups; more than 10 causes permerror.", severity_override="error"))
    return out


def parse_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags.setdefault(k.strip().lower(), v.strip())
    return tags


def check_dmarc(domain: str, snap: dict[str, Any]) -> list[Finding]:
    owner = "_dmarc." + domain
    recs = [v for v in _txt_values(snap.get("dmarc"), owner) if v.strip().lower().startswith("v=dmarc1")]
    if not recs:
        return [Finding("DNS015", owner, "No DMARC record found at " + owner + ".")]
    out: list[Finding] = []
    if len(recs) > 1:
        out.append(Finding("DNS015", owner, "Multiple DMARC records found; receivers ignore DMARC when more than one record exists."))
    tags = parse_tags(recs[0])
    policy = tags.get("p", "").lower()
    if policy not in ("none", "quarantine", "reject"):
        out.append(Finding("DNS015", owner, "DMARC record has no valid p= policy."))
    elif policy == "none":
        out.append(Finding("DNS015", owner, "DMARC policy is p=none (monitoring only); consider p=quarantine or p=reject once reports are reviewed."))
    pct = tags.get("pct")
    if pct and pct.isdigit() and int(pct) < 100 and policy in ("quarantine", "reject"):
        out.append(Finding("DNS015", owner, "DMARC pct=" + pct + " applies the policy to only part of the mail.", severity_override="info"))
    return out


def check_mta_sts(domain: str, snap: dict[str, Any]) -> list[Finding]:
    owner = "_mta-sts." + domain
    recs = [v for v in _txt_values(snap.get("mta_sts"), owner) if v.strip().lower().startswith("v=stsv1")]
    if not recs:
        return [Finding("DNS016", owner, "No MTA-STS record (v=STSv1) found at " + owner + ".")]
    return []


def evaluate(domain: str, snap: dict[str, Any], now: float | None = None, warn_hours: float = DEFAULT_WARN_HOURS,
             dane_port: int | None = None, lookup: Lookup | None = None) -> list[Finding]:
    now = time.time() if now is None else now
    out: list[Finding] = []
    out += check_dnssec(domain, snap, now, warn_hours)
    out += check_caa(domain, snap)
    if dane_port:
        out += check_tlsa(domain, snap, dane_port)
    out += check_spf(domain, snap, lookup)
    out += check_dmarc(domain, snap)
    out += check_mta_sts(domain, snap)
    return out


def collect_live(client: DohClient, domain: str, dane_port: int | None = None) -> dict[str, Any]:
    snap: dict[str, Any] = {
        "dnskey": client.query(domain, "DNSKEY"),
        "ds": client.query(domain, "DS"),
        "soa": client.query(domain, "SOA"),
        "soa_cd": client.query(domain, "SOA", cd=True),
        "caa": client.query(domain, "CAA", do=False),
        "txt": client.query(domain, "TXT", do=False),
        "dmarc": client.query("_dmarc." + domain, "TXT", do=False),
        "mta_sts": client.query("_mta-sts." + domain, "TXT", do=False),
        "nsec3param": client.query(domain, "NSEC3PARAM", do=False),
    }
    if dane_port:
        snap["tlsa"] = client.query("_" + str(dane_port) + "._tcp." + domain, "TLSA")
    return snap


def live_lookup_factory(client: DohClient) -> Lookup:
    cache: dict[str, list[str] | None] = {}

    def lookup(name: str) -> list[str] | None:
        if name in cache:
            return cache[name]
        try:
            safe = normalize_domain(name) if not name.startswith("_") else name
        except TargetRejected:
            cache[name] = None
            return None
        try:
            vals = _txt_values(client.query(safe, "TXT", do=False))
        except ResolverError:
            vals = None
        cache[name] = vals
        return vals

    return lookup
