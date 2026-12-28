"""DMARC and DMARCbis (RFC 9989, RFC 9990, RFC 9991) TXT record parser and validator."""

from __future__ import annotations

import re

from .model import DmarcTxtRecord

_VALID_POLICIES = {"none", "quarantine", "reject"}
_VALID_ALIGNMENTS = {"r", "s"}
_VALID_PSD = {"y", "n", "u"}
_VALID_TESTING = {"y", "n"}
_VALID_FO_TOKENS = {"0", "1", "d", "s"}
_KNOWN_TAGS = {
    "v", "p", "sp", "np", "psd", "t", "adkim", "aspf", "fo", "rua", "ruf", "ri", "pct", "rf",
}
_URI_RE = re.compile(r"^mailto:[^\s,!]+(?:!\d+[kmgt]?)?$", re.IGNORECASE)


def _strip_txt_wrapping(raw: str) -> str:
    text = raw.strip()
    if text.startswith('"') and text.endswith('"'):
        chunks = re.findall(r'"([^"]*)"', text)
        if chunks:
            return "".join(chunks).strip()
    return text


def parse_dmarc_record(raw_record: str) -> DmarcTxtRecord:
    """Parse and validate a DMARC / DMARCbis TXT record (RFC 7489 + RFC 9989/9990/9991)."""
    cleaned = _strip_txt_wrapping(raw_record)
    syntax_errors: list[str] = []
    warnings: list[str] = []
    unknown_tags: list[str] = []
    duplicate_tags: list[str] = []
    tags: dict[str, str] = {}

    if not cleaned:
        return DmarcTxtRecord(
            raw=raw_record,
            syntax_errors=("DMARC record is empty",),
        )

    raw_parts = [part.strip() for part in cleaned.split(";")]
    ordered_keys: list[str] = []

    for idx, part in enumerate(raw_parts):
        if not part:
            continue
        if "=" not in part:
            syntax_errors.append(f"Malformed tag-value pair at position {idx + 1}: {part!r} (missing '=')")
            continue
        key_raw, val_raw = part.split("=", 1)
        key = key_raw.strip().lower()
        val = val_raw.strip()
        if not key:
            syntax_errors.append(f"Empty tag name in {part!r}")
            continue
        if key in tags:
            duplicate_tags.append(key)
            syntax_errors.append(f"Duplicate DMARC tag '{key}'")
            continue
        ordered_keys.append(key)
        tags[key] = val
        if key not in _KNOWN_TAGS:
            unknown_tags.append(key)

    # 1. Version tag v MUST be first and exact "DMARC1"
    version = tags.get("v", "")
    if not ordered_keys or ordered_keys[0] != "v":
        syntax_errors.append("First tag in DMARC record must be 'v=DMARC1'")
    if version != "DMARC1":
        syntax_errors.append(f"Invalid or missing version tag 'v': expected 'DMARC1', got {version!r}")

    # 2. Policy tag p is required
    p = tags.get("p", "").lower()
    if not p:
        syntax_errors.append("Missing required policy tag 'p' (must be none, quarantine, or reject)")
    elif p not in _VALID_POLICIES:
        syntax_errors.append(f"Invalid policy 'p={p}': expected one of none, quarantine, reject")

    # 3. Subdomain policy sp
    sp = tags.get("sp", "").lower()
    if "sp" in tags and sp not in _VALID_POLICIES:
        syntax_errors.append(f"Invalid subdomain policy 'sp={sp}': expected one of none, quarantine, reject")

    # 4. DMARCbis non-existent subdomain policy np (RFC 9989)
    np_val = tags.get("np", "").lower()
    if "np" in tags and np_val not in _VALID_POLICIES:
        syntax_errors.append(
            f"Invalid DMARCbis non-existent subdomain policy 'np={np_val}': expected none, quarantine, or reject"
        )

    # 5. DMARCbis Public Suffix Domain psd (RFC 9989)
    psd = tags.get("psd", "").lower()
    if "psd" in tags and psd not in _VALID_PSD:
        syntax_errors.append(f"Invalid DMARCbis Public Suffix Domain tag 'psd={psd}': expected y, n, or u")

    # 6. DMARCbis testing mode t (RFC 9989)
    t_val = tags.get("t", "").lower()
    if "t" in tags and t_val not in _VALID_TESTING:
        syntax_errors.append(f"Invalid DMARCbis testing mode tag 't={t_val}': expected y or n")

    # 7. Alignment modes adkim and aspf
    adkim = tags.get("adkim", "r").lower()
    if "adkim" in tags and adkim not in _VALID_ALIGNMENTS:
        syntax_errors.append(f"Invalid DKIM alignment 'adkim={adkim}': expected r or s")

    aspf = tags.get("aspf", "r").lower()
    if "aspf" in tags and aspf not in _VALID_ALIGNMENTS:
        syntax_errors.append(f"Invalid SPF alignment 'aspf={aspf}': expected r or s")

    # 8. Failure reporting options fo
    fo = tags.get("fo", "0").lower()
    if "fo" in tags:
        tokens = [tok.strip() for tok in fo.split(":") if tok.strip()]
        if not tokens or any(tok not in _VALID_FO_TOKENS for tok in tokens):
            syntax_errors.append(
                f"Invalid failure option 'fo={fo}': expected colon-separated subset of 0, 1, d, s"
            )

    # 9. Reporting URIs rua and ruf
    rua_list: list[str] = []
    if "rua" in tags:
        for uri in [u.strip() for u in tags["rua"].split(",") if u.strip()]:
            if not _URI_RE.match(uri):
                syntax_errors.append(f"Invalid rua URI {uri!r}: expected mailto: URI")
            else:
                rua_list.append(uri)
        if not rua_list:
            syntax_errors.append("Empty 'rua' tag value")

    ruf_list: list[str] = []
    if "ruf" in tags:
        for uri in [u.strip() for u in tags["ruf"].split(",") if u.strip()]:
            if not _URI_RE.match(uri):
                syntax_errors.append(f"Invalid ruf URI {uri!r}: expected mailto: URI")
            else:
                ruf_list.append(uri)
        if not ruf_list:
            syntax_errors.append("Empty 'ruf' tag value")

    # 10. Reporting interval ri
    ri_val: int | None = None
    if "ri" in tags:
        raw_ri = tags["ri"]
        try:
            ri_val = int(raw_ri)
            if ri_val <= 0:
                syntax_errors.append(f"Invalid reporting interval 'ri={raw_ri}': must be a positive integer")
            elif ri_val < 3600:
                warnings.append(
                    f"Reporting interval ri={ri_val}s is unusually short (<3600s); receivers typically default to 86400s"
                )
        except ValueError:
            syntax_errors.append(f"Invalid reporting interval 'ri={raw_ri}': must be an integer")

    # 11. Deprecated pct tag under DMARCbis (RFC 9989)
    pct_val: int | None = None
    if "pct" in tags:
        raw_pct = tags["pct"]
        try:
            pct_val = int(raw_pct)
            if pct_val < 0 or pct_val > 100:
                syntax_errors.append(f"Invalid percentage 'pct={raw_pct}': must be 0..100")
            else:
                warnings.append(
                    f"Tag 'pct={pct_val}' is deprecated in DMARCbis (RFC 9989); use 't=y' for testing or enforce full policy"
                )
        except ValueError:
            syntax_errors.append(f"Invalid percentage 'pct={raw_pct}': must be an integer 0..100")

    # 12. Deprecated rf tag under DMARCbis
    rf_val = tags.get("rf", "").lower()
    if "rf" in tags:
        if rf_val != "afrf":
            syntax_errors.append(f"Invalid report format 'rf={rf_val}': only 'afrf' is defined")
        else:
            warnings.append("Tag 'rf=afrf' is deprecated in DMARCbis (RFC 9989) and may be omitted")

    return DmarcTxtRecord(
        raw=raw_record,
        version=version,
        p=p,
        sp=sp,
        np=np_val,
        psd=psd,
        t=t_val,
        adkim=adkim,
        aspf=aspf,
        fo=fo,
        rua=tuple(rua_list),
        ruf=tuple(ruf_list),
        ri=ri_val,
        pct=pct_val,
        rf=rf_val,
        unknown_tags=tuple(unknown_tags),
        duplicate_tags=tuple(duplicate_tags),
        syntax_errors=tuple(syntax_errors),
        warnings=tuple(warnings),
        tags=tags,
    )
