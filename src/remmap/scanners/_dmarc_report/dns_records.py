"""Offline audits for SPF, DKIM, MTA-STS, and BIMI records supplied by the operator."""

from __future__ import annotations

import base64
import binascii
import re
from pathlib import Path
from typing import Callable

from .model import Finding

FindingFactory = Callable[..., Finding]

_DNS_LOOKUP_MECHANISMS = frozenset({"include", "a", "mx", "ptr", "exists"})
_SPF_MECHANISMS = frozenset({"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"})
_SPF_MODIFIERS = frozenset({"redirect", "exp"})
_DOMAIN_RE = re.compile(r"^[a-z0-9_%{}.,:+/-]+$", re.IGNORECASE)


def read_record_argument(value: str) -> str:
    """Accept either an inline record/policy string or a path to a local file containing it."""
    candidate = value.strip()
    if candidate and "\n" not in candidate and len(candidate) < 4096:
        try:
            p = Path(candidate)
            if p.is_file():
                return p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
    return value


def _parse_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.replace("\n", " ").split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        key = k.strip().lower()
        if key and key not in tags:
            tags[key] = "".join(v.split()) if key == "p" else v.strip()
    return tags


# ---------------------------------------------------------------- SPF

def audit_spf_record(record: str, mk: FindingFactory, domain: str = "") -> tuple[dict, list[Finding]]:
    text = " ".join(record.replace('"', " ").split())
    findings: list[Finding] = []
    target = f"spf:{domain or '<record>'}"
    terms = text.split(" ") if text else []
    info: dict = {"record": text, "dns_lookup_terms": 0, "mechanisms": []}

    if not terms or terms[0].lower() != "v=spf1":
        findings.append(mk("DMARC024", "SPF record does not start with 'v=spf1'; receivers treat it as absent.", target, domain=domain, severity="error"))
        return info, findings

    lookups = 0
    lookup_terms: list[str] = []
    all_qualifier: str | None = None
    ptr_seen = False
    void_like: list[str] = []
    unknown: list[str] = []
    includes: list[str] = []

    for raw in terms[1:]:
        term = raw.strip()
        if not term:
            continue
        qualifier = ""
        if term[0] in "+-~?":
            qualifier, term = term[0], term[1:]
        low = term.lower()
        if "=" in low and low.split("=", 1)[0] in _SPF_MODIFIERS:
            name, val = low.split("=", 1)
            if name == "redirect":
                lookups += 1
                lookup_terms.append(raw)
                if not val:
                    void_like.append(raw)
            continue
        name = re.split(r"[:/]", low, maxsplit=1)[0]
        info["mechanisms"].append(raw)
        if name not in _SPF_MECHANISMS:
            unknown.append(raw)
            continue
        if name in _DNS_LOOKUP_MECHANISMS:
            lookups += 1
            lookup_terms.append(raw)
        if name == "include":
            includes.append(low.split(":", 1)[1] if ":" in low else "")
        if name == "ptr":
            ptr_seen = True
        if name in ("include", "exists", "ptr") or (name == "redirect"):
            if ":" not in low or not low.split(":", 1)[1]:
                if name != "ptr" or ":" in low:
                    void_like.append(raw)
            else:
                dom = low.split(":", 1)[1]
                if not _DOMAIN_RE.match(dom):
                    void_like.append(raw)
        if name == "all":
            all_qualifier = qualifier or "+"

    info["dns_lookup_terms"] = lookups
    info["dns_lookup_mechanisms"] = lookup_terms
    info["all_qualifier"] = all_qualifier
    info["includes"] = includes

    if lookups > 10:
        findings.append(mk("DMARC024", f"SPF record uses {lookups} DNS-lookup mechanisms ({', '.join(lookup_terms)}); RFC 7208 limits evaluation to 10 DNS lookups and exceeding it yields permerror.", target, domain=domain, severity="error", count=lookups))
    elif lookups == 10:
        findings.append(mk("DMARC024", "SPF record uses exactly 10 DNS-lookup mechanisms; any additional lookup inside an included record will exceed the RFC 7208 limit.", target, domain=domain, severity="warning", count=lookups))
    if includes:
        findings.append(mk("DMARC024", f"SPF record includes {len(includes)} external record(s) ({', '.join(i or '<empty>' for i in includes)}); lookups inside included records also count toward the 10-lookup limit and cannot be expanded offline.", target, domain=domain, severity="info", count=len(includes)))
    if all_qualifier == "+":
        findings.append(mk("DMARC024", "SPF record ends with '+all' (or bare 'all'), which authorizes every sender and defeats SPF.", target, domain=domain, severity="error"))
    elif all_qualifier == "?":
        findings.append(mk("DMARC024", "SPF record uses '?all' (neutral), which gives receivers no signal about unauthorized senders.", target, domain=domain, severity="warning"))
    elif all_qualifier is None and "redirect" not in " ".join(t.lower() for t in terms[1:]):
        findings.append(mk("DMARC024", "SPF record has no 'all' mechanism and no redirect= modifier; unmatched senders default to neutral.", target, domain=domain, severity="warning"))
    if ptr_seen:
        findings.append(mk("DMARC024", "SPF record uses the deprecated 'ptr' mechanism (RFC 7208 section 5.5), which is slow and unreliable.", target, domain=domain, severity="warning"))
    if void_like:
        findings.append(mk("DMARC024", f"SPF mechanism(s) with an empty or invalid domain ({', '.join(void_like)}) are likely to produce void lookups; more than 2 void lookups yields permerror.", target, domain=domain, severity="warning", count=len(void_like)))
    if unknown:
        findings.append(mk("DMARC024", f"Unknown SPF term(s): {', '.join(unknown)}.", target, domain=domain, severity="error", count=len(unknown)))
    if len([t for t in terms if t.lower().startswith("v=spf1")]) > 1:
        findings.append(mk("DMARC024", "Multiple 'v=spf1' tokens found; publish exactly one SPF record.", target, domain=domain, severity="error"))
    return info, findings


# ---------------------------------------------------------------- DKIM

def _der_read(data: bytes, pos: int) -> tuple[int, bytes, int]:
    if pos >= len(data):
        raise ValueError("truncated DER")
    tag = data[pos]
    pos += 1
    if pos >= len(data):
        raise ValueError("truncated DER length")
    length = data[pos]
    pos += 1
    if length & 0x80:
        nbytes = length & 0x7F
        if nbytes == 0 or nbytes > 4 or pos + nbytes > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[pos:pos + nbytes], "big")
        pos += nbytes
    if pos + length > len(data):
        raise ValueError("truncated DER value")
    return tag, data[pos:pos + length], pos + length


def rsa_modulus_bits(der: bytes) -> int | None:
    """Return RSA modulus size in bits from SubjectPublicKeyInfo or PKCS#1 DER, else None."""
    tag, outer, _ = _der_read(der, 0)
    if tag != 0x30:
        return None
    tag1, first, after_first = _der_read(outer, 0)
    rsa_seq: bytes | None = None
    if tag1 == 0x30:
        # SubjectPublicKeyInfo: AlgorithmIdentifier, BIT STRING
        tag2, bitstr, _ = _der_read(outer, after_first)
        if tag2 != 0x03 or not bitstr:
            return None
        # Algorithm OID for rsaEncryption: 1.2.840.113549.1.1.1
        if b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" not in first:
            return None
        tag3, rsa_seq, _ = _der_read(bitstr[1:], 0)
        if tag3 != 0x30:
            return None
    elif tag1 == 0x02:
        rsa_seq = outer
    if rsa_seq is None:
        return None
    tagm, modulus, _ = _der_read(rsa_seq, 0)
    if tagm != 0x02:
        return None
    mod = modulus.lstrip(b"\x00")
    return int.from_bytes(mod, "big").bit_length() if mod else 0


def audit_dkim_record(record: str, mk: FindingFactory, domain: str = "", selector: str = "") -> tuple[dict, list[Finding]]:
    text = " ".join(record.split())
    tags = _parse_tags(text)
    findings: list[Finding] = []
    target = f"dkim:{domain or '<record>'}" + (f":{selector}" if selector else "")
    key_type = tags.get("k", "rsa").lower() or "rsa"
    info: dict = {"record": text, "key_type": key_type, "key_bits": None, "flags": tags.get("t", ""), "hashes": tags.get("h", "")}

    if "v" in tags and tags["v"].upper() != "DKIM1":
        findings.append(mk("DMARC025", f"DKIM record version v={tags['v']} is not DKIM1.", target, domain=domain, severity="error"))
    pub = tags.get("p")
    if pub is None:
        findings.append(mk("DMARC025", "DKIM record has no p= public key tag.", target, domain=domain, severity="error"))
        return info, findings
    if pub == "":
        findings.append(mk("DMARC025", "DKIM record has an empty p= tag, which revokes the key.", target, domain=domain, severity="warning"))
        return info, findings
    try:
        der = base64.b64decode(pub + "=" * (-len(pub) % 4), validate=False)
    except (binascii.Error, ValueError):
        der = b""
    if not der:
        findings.append(mk("DMARC025", "DKIM p= public key is not valid base64.", target, domain=domain, severity="error"))
    elif key_type == "rsa":
        try:
            bits = rsa_modulus_bits(der)
        except ValueError:
            bits = None
        info["key_bits"] = bits
        if bits is None:
            findings.append(mk("DMARC025", "DKIM RSA public key could not be decoded as SubjectPublicKeyInfo or PKCS#1.", target, domain=domain, severity="warning"))
        elif bits < 1024:
            findings.append(mk("DMARC025", f"DKIM RSA key is only {bits} bits; keys below 1024 bits are trivially factorable.", target, domain=domain, severity="error", count=bits))
        elif bits < 2048:
            findings.append(mk("DMARC025", f"DKIM RSA key is {bits} bits; use at least 2048-bit RSA keys.", target, domain=domain, severity="warning", count=bits))
    elif key_type == "ed25519":
        info["key_bits"] = len(der) * 8

    flags = {f.strip().lower() for f in tags.get("t", "").split(":") if f.strip()}
    if "y" in flags:
        findings.append(mk("DMARC025", "DKIM record is in test mode (t=y); receivers must not treat failures differently, but signers often leave test mode on after rollout.", target, domain=domain, severity="warning"))
    hashes = {h.strip().lower() for h in tags.get("h", "").split(":") if h.strip()}
    if "sha1" in hashes and "sha256" not in hashes:
        findings.append(mk("DMARC025", "DKIM record only permits the weak hash algorithm h=sha1.", target, domain=domain, severity="warning"))
    elif "sha1" in hashes:
        findings.append(mk("DMARC025", "DKIM record permits the weak hash algorithm sha1 alongside sha256; restrict h= to sha256.", target, domain=domain, severity="info"))
    return info, findings


# ---------------------------------------------------------------- MTA-STS

def parse_mta_sts_policy(text: str) -> dict[str, object]:
    policy: dict[str, object] = {"mx": []}
    for line in text.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip().lower()
        val = v.strip()
        if key == "mx":
            policy["mx"].append(val.lower())  # type: ignore[union-attr]
        elif key not in policy:
            policy[key] = val
    return policy


def audit_mta_sts_policy(text: str, mk: FindingFactory, domain: str = "") -> tuple[dict, list[Finding]]:
    policy = parse_mta_sts_policy(text)
    findings: list[Finding] = []
    target = f"mta-sts:{domain or '<policy>'}"
    version = str(policy.get("version", ""))
    mode = str(policy.get("mode", "")).lower()
    if version.upper() != "STSV1":
        findings.append(mk("DMARC026", f"MTA-STS policy version is '{version or 'missing'}', expected 'STSv1'.", target, domain=domain, severity="error"))
    if mode == "testing":
        findings.append(mk("DMARC026", "MTA-STS policy is in mode: testing; TLS failures are reported but sending MTAs still deliver over unauthenticated or plaintext connections.", target, domain=domain, severity="warning"))
    elif mode == "none":
        findings.append(mk("DMARC026", "MTA-STS policy mode is 'none', which disables the policy.", target, domain=domain, severity="warning"))
    elif mode != "enforce":
        findings.append(mk("DMARC026", f"MTA-STS policy mode is '{mode or 'missing'}', expected enforce, testing, or none.", target, domain=domain, severity="error"))
    max_age_raw = str(policy.get("max_age", ""))
    max_age: int | None
    try:
        max_age = int(max_age_raw)
    except ValueError:
        max_age = None
    if max_age is None:
        findings.append(mk("DMARC026", "MTA-STS policy is missing a valid max_age value.", target, domain=domain, severity="error"))
    elif max_age < 86400:
        findings.append(mk("DMARC026", f"MTA-STS max_age is {max_age} seconds (under 1 day); cached policies expire quickly and downgrade protection lapses.", target, domain=domain, severity="warning", count=max_age))
    elif max_age < 604800:
        findings.append(mk("DMARC026", f"MTA-STS max_age is {max_age} seconds (under 7 days); RFC 8461 recommends weeks or longer (for example 604800 or more).", target, domain=domain, severity="info", count=max_age))
    elif max_age > 31557600:
        findings.append(mk("DMARC026", f"MTA-STS max_age is {max_age} seconds, above the RFC 8461 maximum of 31557600.", target, domain=domain, severity="warning", count=max_age))
    if not policy["mx"]:
        findings.append(mk("DMARC026", "MTA-STS policy lists no mx: hosts.", target, domain=domain, severity="error"))
    policy["max_age"] = max_age
    policy["mode"] = mode
    return policy, findings


# ---------------------------------------------------------------- BIMI

def audit_bimi_record(
    record: str,
    mk: FindingFactory,
    domain: str = "",
    dmarc_policy: str = "",
) -> tuple[dict, list[Finding]]:
    text = " ".join(record.split())
    tags = _parse_tags(text)
    findings: list[Finding] = []
    target = f"bimi:{domain or '<record>'}"
    logo = tags.get("l", "")
    authority = tags.get("a", "")
    info = {"record": text, "logo": logo, "authority": authority, "dmarc_policy": dmarc_policy}

    if tags.get("v", "").upper() != "BIMI1":
        findings.append(mk("DMARC027", "BIMI record does not declare v=BIMI1.", target, domain=domain, severity="error"))
    if not logo:
        findings.append(mk("DMARC027", "BIMI record has no l= logo location; mailbox providers will not display an indicator.", target, domain=domain, severity="warning"))
    elif not logo.lower().startswith("https://"):
        findings.append(mk("DMARC027", f"BIMI logo location l={logo[:120]} is not an HTTPS URL.", target, domain=domain, severity="error"))
    if authority:
        if not authority.lower().startswith("https://"):
            findings.append(mk("DMARC027", f"BIMI authority evidence location a={authority[:120]} is not an HTTPS URL.", target, domain=domain, severity="error"))
    else:
        findings.append(mk("DMARC027", "BIMI record has no a= authority evidence (VMC/CMC) URL; providers that require a Verified Mark Certificate will not display the logo.", target, domain=domain, severity="info"))
    pol = (dmarc_policy or "").lower()
    if pol in ("quarantine", "reject"):
        pass
    elif pol:
        findings.append(mk("DMARC027", f"BIMI requires DMARC enforcement, but the DMARC policy is p={pol}; publish p=quarantine or p=reject (with pct=100 if present).", target, domain=domain, severity="warning"))
    else:
        findings.append(mk("DMARC027", "BIMI requires DMARC enforcement (p=quarantine or p=reject); no DMARC policy was supplied, so readiness could not be confirmed. Pass --record with the DMARC TXT record.", target, domain=domain, severity="info"))
    info["ready"] = bool(logo.lower().startswith("https://")) and pol in ("quarantine", "reject")
    return info, findings
