"""Offline audit of DNS JSON snapshots and BIND-style zone files. No network access."""

from __future__ import annotations

import json
import os
from typing import Any

from .checks import evaluate, spf_records, txt_strings
from .doh import TYPE_CODES, TYPE_NAMES
from .rules import Finding

MAX_FILE = 20_000_000

KEY_ALIASES = {
    "dnskey": "dnskey", "ds": "ds", "soa": "soa", "soa_cd": "soa_cd", "cd": "soa_cd",
    "caa": "caa", "txt": "txt", "spf": "txt", "dmarc": "dmarc", "mta_sts": "mta_sts",
    "mta-sts": "mta_sts", "tlsa": "tlsa", "dane": "tlsa", "nsec3param": "nsec3param",
}


class AuditInputError(ValueError):
    pass


def _type_code(value: Any) -> int | None:
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        v = value.strip().upper()
        if v.isdigit():
            return int(v)
        if v.startswith("TYPE") and v[4:].isdigit():
            return int(v[4:])
        return TYPE_CODES.get(v)
    return None


def _norm_response(obj: Any) -> dict[str, Any] | None:
    if obj is None:
        return None
    if isinstance(obj, dict) and ("Answer" in obj or "Status" in obj):
        resp = dict(obj)
        fixed = []
        for rr in resp.get("Answer") or []:
            if isinstance(rr, dict):
                rr = dict(rr)
                code = _type_code(rr.get("type"))
                if code is not None:
                    rr["type"] = code
                fixed.append(rr)
        resp["Answer"] = fixed
        return resp
    if isinstance(obj, list):
        return {"Status": 0, "AD": False, "Answer": [_norm_record(r) for r in obj if isinstance(r, dict)]}
    raise AuditInputError("response entries must be DoH JSON objects or lists of records")


def _norm_record(r: dict[str, Any]) -> dict[str, Any]:
    code = _type_code(r.get("type"))
    data = r.get("data", r.get("value", ""))
    if isinstance(data, list):
        data = " ".join(str(x) for x in data)
    return {"name": str(r.get("name", "")), "type": code, "TTL": r.get("ttl", r.get("TTL", 0)), "data": str(data)}


def snapshot_from_json(doc: Any, fallback_domain: str = "") -> tuple[str, dict[str, Any], int | None]:
    """Return (domain, snapshot, dane_port) from a JSON document."""
    if not isinstance(doc, dict):
        raise AuditInputError("JSON input must be an object")
    domain = str(doc.get("domain") or doc.get("zone") or fallback_domain).strip().rstrip(".").lower()
    dane_port = doc.get("dane_port")
    dane_port = int(dane_port) if isinstance(dane_port, int) or (isinstance(dane_port, str) and dane_port.isdigit()) else None
    snap: dict[str, Any] = {}
    source = doc.get("responses") if isinstance(doc.get("responses"), dict) else doc
    for key, value in source.items():
        alias = KEY_ALIASES.get(str(key).lower())
        if alias and (isinstance(value, (dict, list)) or value is None):
            snap[alias] = _norm_response(value)
    if "records" in doc and isinstance(doc["records"], list):
        records = [_norm_record(r) for r in doc["records"] if isinstance(r, dict)]
        snap.update(_snapshot_from_records(domain, records, bool(doc.get("ad", False)), doc))
    if not snap and ("Answer" in doc or "Status" in doc):
        q = (doc.get("Question") or [{}])[0]
        domain = domain or str(q.get("name", "")).rstrip(".").lower()
        code = _type_code(q.get("type"))
        alias = KEY_ALIASES.get(TYPE_NAMES.get(code or -1, "").lower())
        if alias:
            snap[alias] = _norm_response(doc)
    if not snap:
        raise AuditInputError("no DNS responses or records found in JSON input")
    if not domain:
        raise AuditInputError("JSON input has no domain; add a \"domain\" field")
    return domain, snap, dane_port


def _snapshot_from_records(domain: str, records: list[dict[str, Any]], ad: bool, meta: dict[str, Any] | None = None) -> dict[str, Any]:
    meta = meta or {}

    def pick(code: int, owner: str) -> list[dict[str, Any]]:
        owner = owner.rstrip(".").lower()
        return [r for r in records if r.get("type") == code and str(r.get("name", "")).rstrip(".").lower() in (owner, "@")]

    def resp(rrs: list[dict[str, Any]], extra: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return {"Status": 0, "AD": ad, "Answer": list(rrs) + list(extra or [])}

    sigs = [r for r in records if r.get("type") == 46]
    snap = {
        "dnskey": resp(pick(48, domain), [s for s in sigs if str(s.get("name", "")).rstrip(".").lower() in (domain, "@")]),
        "ds": resp(pick(43, domain)),
        "soa": resp(pick(6, domain), [s for s in sigs]),
        "caa": resp(pick(257, domain)),
        "txt": resp(pick(16, domain)),
        "dmarc": resp(pick(16, "_dmarc." + domain)),
        "mta_sts": resp(pick(16, "_mta-sts." + domain)),
        "nsec3param": resp(pick(51, domain)),
    }
    if "status" in meta:
        snap["soa"]["Status"] = int(meta["status"])
    if "cd_status" in meta:
        snap["soa_cd"] = {"Status": int(meta["cd_status"]), "AD": False, "CD": True, "Answer": []}
    if meta.get("bogus") is True:
        snap["soa"]["Status"] = 2
        snap["soa_cd"] = {"Status": 0, "AD": False, "CD": True, "Answer": []}
    tlsa = [r for r in records if r.get("type") == 52]
    if tlsa:
        snap["tlsa"] = resp(tlsa, [s for s in sigs if s in tlsa])
        snap["tlsa"]["Answer"] = tlsa
    snap["_records"] = records
    return snap


def _strip_comment(line: str) -> str:
    out = []
    in_quote = False
    for ch in line:
        if ch == '"':
            in_quote = not in_quote
        if ch == ";" and not in_quote:
            break
        out.append(ch)
    return "".join(out)


def _split_tokens(text: str) -> list[str]:
    tokens: list[str] = []
    cur = ""
    in_quote = False
    for ch in text:
        if ch == '"':
            in_quote = not in_quote
            cur += ch
        elif ch.isspace() and not in_quote:
            if cur:
                tokens.append(cur)
                cur = ""
        else:
            cur += ch
    if cur:
        tokens.append(cur)
    return tokens


def parse_zone(text: str, origin_hint: str = "") -> tuple[str, list[dict[str, Any]]]:
    """Parse a BIND-style master file into presentation records."""
    origin = origin_hint.rstrip(".").lower()
    records: list[dict[str, Any]] = []
    logical: list[tuple[str, int, bool]] = []
    buf = ""
    depth = 0
    start_line = 0
    start_blank = False
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw)
        if not buf.strip():
            start_line = lineno
            start_blank = raw[:1] in (" ", "\t")
        for ch in line:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
        buf += " " + _strip_parens(line)
        if depth == 0:
            if buf.strip():
                logical.append((buf, start_line, start_blank))
            buf = ""
    if buf.strip():
        logical.append((buf, start_line, start_blank))

    last_owner = "@"
    for text_line, lineno, leading_space in logical:
        stripped = text_line.strip()
        if stripped.upper().startswith("$ORIGIN"):
            parts = stripped.split()
            if len(parts) >= 2:
                origin = parts[1].rstrip(".").lower()
            continue
        if stripped.startswith("$"):
            continue
        tokens = _split_tokens(stripped)
        if not tokens:
            continue
        if leading_space:
            owner = last_owner
        else:
            owner = tokens.pop(0)
            last_owner = owner
        ttl = 0
        rtype = None
        while tokens:
            tok = tokens.pop(0)
            if tok.isdigit():
                ttl = int(tok)
                continue
            if tok.upper() in ("IN", "CH", "HS", "CS"):
                continue
            rtype = tok.upper()
            break
        if rtype is None:
            continue
        code = _type_code(rtype)
        if code is None:
            continue
        fqdn = _fqdn(owner, origin)
        data = " ".join(tokens)
        records.append({"name": fqdn, "type": code, "TTL": ttl, "data": data, "line": lineno})
    if not origin:
        for r in records:
            if r["type"] == 6:
                origin = str(r["name"])
                break
    return origin, records


def _strip_parens(line: str) -> str:
    out = []
    in_quote = False
    for ch in line:
        if ch == '"':
            in_quote = not in_quote
        if ch in "()" and not in_quote:
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def _fqdn(owner: str, origin: str) -> str:
    if owner == "@":
        return origin
    if owner.endswith("."):
        return owner.rstrip(".").lower()
    if not origin:
        return owner.lower()
    return (owner + "." + origin).lower()


def _dane_port_from_records(domain: str, records: list[dict[str, Any]]) -> int | None:
    for r in records:
        if r.get("type") != 52:
            continue
        name = str(r.get("name", "")).lower()
        suffix = "._tcp." + domain
        if name.startswith("_") and name.endswith(suffix):
            port = name[1:-len(suffix)]
            if port.isdigit():
                return int(port)
    return None


def audit_text(text: str, filename: str, now: float | None = None, warn_hours: float = 72,
               dane_port: int | None = None) -> tuple[str, list[Finding], dict[str, Any]]:
    stripped = text.lstrip()
    dane_in_file = None
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise AuditInputError("invalid JSON: " + str(exc))
        if isinstance(doc, list):
            doc = {"records": doc}
        domain, snap, dane_in_file = snapshot_from_json(doc, "")
        records = snap.get("_records", [])
    else:
        hint = ""
        base = os.path.basename(filename)
        for suffix in (".zone", ".db", ".txt"):
            if base.endswith(suffix):
                base = base[: -len(suffix)]
        if "." in base:
            hint = base
        domain, records = parse_zone(text, hint)
        if not domain:
            raise AuditInputError("could not determine the zone origin; add $ORIGIN or name the file <domain>.zone")
        snap = _snapshot_from_records(domain, records, any(r["type"] == 46 for r in records))
        # Offline zone files carry no resolver AD flag; treat present RRSIGs as the signed state.
    port = dane_port or dane_in_file or _dane_port_from_records(domain, records)

    txt_index: dict[str, list[str]] = {}
    for r in records:
        if r.get("type") == 16:
            txt_index.setdefault(str(r.get("name", "")).rstrip(".").lower(), []).append(txt_strings(str(r.get("data", ""))))

    def lookup(name: str) -> list[str] | None:
        return txt_index.get(name)

    findings = evaluate(domain, snap, now=now, warn_hours=warn_hours, dane_port=port, lookup=lookup if records else None)
    line_by_type: dict[str, int] = {}
    for r in records:
        tname = TYPE_NAMES.get(r.get("type"), "")
        if "line" in r and tname not in line_by_type:
            line_by_type[tname] = r["line"]
    rule_type = {"DNS003": "DNSKEY", "DNS004": "DNSKEY", "DNS002": "DS", "DNS005": "RRSIG", "DNS006": "RRSIG",
                 "DNS009": "CAA", "DNS010": "CAA", "DNS011": "TLSA", "DNS012": "TLSA", "DNS013": "TXT", "DNS014": "TXT"}
    for f in findings:
        f.path = filename
        ln = line_by_type.get(rule_type.get(f.rule_id, ""))
        if ln:
            f.line = ln
    return domain, findings, {"records": len(records), "dane_port": port}


def audit_file(path: str, now: float | None = None, warn_hours: float = 72, dane_port: int | None = None) -> tuple[str, list[Finding], dict[str, Any]]:
    if os.path.getsize(path) > MAX_FILE:
        raise AuditInputError("file is larger than 20 MB")
    with open(path, encoding="utf-8", errors="replace") as fh:
        return audit_text(fh.read(), path, now=now, warn_hours=warn_hours, dane_port=dane_port)
