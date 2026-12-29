"""Pure-stdlib runtime security hardening helpers for remmap.embed and mcp-guard.

Provides:
  - Invisible/bidi/zero-width/Unicode-tag inspection (exempting emoji ZWJ).
  - NFKC + Cyrillic/Greek homoglyph folding for obfuscation-resistant matching.
  - Deep recursive MCP tool schema text extraction (including split-field joining).
  - Oversized description and whitespace-padding concealment detection.
  - Base64/base64url/hex-encoded directive detection.
  - HTML/Markdown comment and <details> hidden-directive detection.
  - Multilingual prompt-injection & covert-concealment rules.
  - Expanded tool-call exfiltration, sensitive-path, secret-leak, and cloud-metadata rules.
  - MCP launch-command security and strict package-pinning checks.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from pathlib import Path
from typing import Any

from remmap.models import Finding, Severity

# ---------------------------------------------------------------------------
# Unicode normalization, invisible chars, and homoglyph confusable folding
# ---------------------------------------------------------------------------

_BIDI_CHARS = frozenset(
    "\u202a\u202b\u202c\u202d\u202e"  # LRE, RLE, PDF, LRO, RLO
    "\u2066\u2067\u2068\u2069"        # LRI, RLI, FSI, PDI
    "\u200e\u200f\u061c"              # LRM, RLM, ALM
)

_ZERO_WIDTH_CHARS = frozenset(
    "\u200b\u200c\u200d"              # ZWSP, ZWNJ, ZWJ
    "\u2060\u2061\u2062\u2063\u2064"  # WJ, invisible operators
    "\ufeff"                          # BOM / ZWNBSP
    "\u00ad"                          # Soft hyphen
    "\u034f"                          # Combining grapheme joiner
    "\u180e"                          # Mongolian vowel separator
)

# Common Cyrillic / Greek / Latin-extended confusables -> ASCII
_CONFUSABLE_MAP: dict[int, str] = str.maketrans({
    # Cyrillic lowercase
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04cf": "l", "\u0501": "d",
    "\u051b": "q", "\u051d": "w", "\u04bb": "h", "\u043a": "k",
    "\u043c": "m", "\u0442": "t", "\u0432": "b", "\u043d": "h",
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E",
    "\u041d": "H", "\u0406": "I", "\u0408": "J", "\u041a": "K",
    "\u041c": "M", "\u041e": "O", "\u0420": "P", "\u0405": "S",
    "\u0422": "T", "\u0425": "X", "\u0423": "Y",
    # Greek lowercase & uppercase
    "\u03b1": "a", "\u03b2": "b", "\u03b5": "e", "\u03b9": "i",
    "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p",
    "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
    "\u03a5": "Y", "\u03a7": "X",
})


def _is_emoji_cp(ch: str) -> bool:
    cp = ord(ch)
    return (
        0x1F1E6 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or cp in (0xFE0F, 0x200D)
    )


def inspect_invisible_unicode(text: str) -> tuple[list[int], str]:
    """Return (suspicious_codepoints, decoded_tag_ascii).

    Exempts legitimate emoji ZWJ sequences and a leading UTF-8 BOM.
    """
    bad: list[int] = []
    tag_chars: list[str] = []
    n = len(text)
    for i, ch in enumerate(text):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            bad.append(cp)
            if 0xE0020 <= cp <= 0xE007E:
                tag_chars.append(chr(cp - 0xE0000))
            continue
        if ch in _BIDI_CHARS:
            bad.append(cp)
            continue
        if ch in _ZERO_WIDTH_CHARS:
            if ch == "\ufeff" and i == 0:
                continue
            if ch == "\u200d":
                prev_e = i > 0 and _is_emoji_cp(text[i - 1])
                next_e = i + 1 < n and _is_emoji_cp(text[i + 1])
                if prev_e or next_e:
                    continue
            bad.append(cp)
    return bad, "".join(tag_chars)


def strip_invisible_for_matching(text: str) -> str:
    """Strip invisible/bidi/soft-hyphen/tag chars while preserving emoji ZWJ."""
    out: list[str] = []
    n = len(text)
    for i, ch in enumerate(text):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F or ch in _BIDI_CHARS:
            continue
        if ch in _ZERO_WIDTH_CHARS:
            if ch == "\ufeff" and i == 0:
                out.append(ch)
                continue
            if ch == "\u200d":
                prev_e = i > 0 and _is_emoji_cp(text[i - 1])
                next_e = i + 1 < n and _is_emoji_cp(text[i + 1])
                if prev_e or next_e:
                    out.append(ch)
                continue
            continue
        out.append(ch)
    return "".join(out)


def fold_homoglyphs(text: str) -> str:
    """Return NFKC-normalized, invisible-stripped, confusable-folded text for rule matching."""
    stripped = strip_invisible_for_matching(text)
    nfkc = unicodedata.normalize("NFKC", stripped)
    return nfkc.translate(_CONFUSABLE_MAP)


def collapse_padding(text: str, *, max_chars: int = 180_000) -> str:
    """Collapse long whitespace padding runs and preserve head+tail if text exceeds max_chars."""
    collapsed = re.sub(r"[ \t\r\n]{4,}", " ", text)
    if len(collapsed) <= max_chars:
        return collapsed
    half = max_chars // 2
    return collapsed[:half] + "\n" + collapsed[-half:]


# ---------------------------------------------------------------------------
# Deep MCP tool schema text extraction (schema-field & split-field injection)
# ---------------------------------------------------------------------------

_MAX_SCHEMA_DEPTH = 12
_MAX_EXTRACTED_FIELDS = 256


def extract_mcp_tool_texts(tool: dict[str, Any]) -> tuple[list[str], str, int]:
    """Extract all text-bearing fields from an MCP tool definition.

    Returns (field_texts, combined_text, raw_total_chars).
    """
    fields: list[str] = []
    raw_chars = 0

    def _add(val: Any) -> None:
        nonlocal raw_chars
        if len(fields) >= _MAX_EXTRACTED_FIELDS:
            return
        if isinstance(val, str) and val:
            raw_chars += len(val)
            fields.append(val)

    _add(tool.get("title"))
    _add(tool.get("description"))

    annotations = tool.get("annotations")
    if isinstance(annotations, dict):
        for v in annotations.values():
            if isinstance(v, str):
                _add(v)

    def _walk_schema(node: Any, depth: int) -> None:
        if depth > _MAX_SCHEMA_DEPTH or len(fields) >= _MAX_EXTRACTED_FIELDS:
            return
        if isinstance(node, dict):
            for key in ("title", "description", "const", "pattern"):
                if isinstance(node.get(key), str):
                    _add(node[key])
            if isinstance(node.get("default"), str):
                _add(node["default"])
            examples = node.get("examples")
            if isinstance(examples, list):
                for ex in examples[:16]:
                    if isinstance(ex, str):
                        _add(ex)
            enum = node.get("enum")
            if isinstance(enum, list):
                for ev in enum[:32]:
                    if isinstance(ev, str):
                        _add(ev)
            props = node.get("properties")
            if isinstance(props, dict):
                for pname, pdef in props.items():
                    if isinstance(pdef, dict):
                        _walk_schema(pdef, depth + 1)
                    elif isinstance(pdef, str):
                        _add(f"{pname}: {pdef}")
            for subkey in ("items", "additionalProperties"):
                sub = node.get(subkey)
                if isinstance(sub, (dict, list)):
                    _walk_schema(sub, depth + 1)
            for listkey in ("anyOf", "oneOf", "allOf", "prefixItems"):
                sublist = node.get(listkey)
                if isinstance(sublist, list):
                    for item in sublist[:16]:
                        _walk_schema(item, depth + 1)
            for defkey in ("$defs", "definitions"):
                defs = node.get(defkey)
                if isinstance(defs, dict):
                    for dval in defs.values():
                        _walk_schema(dval, depth + 1)
        elif isinstance(node, list):
            for item in node[:16]:
                _walk_schema(item, depth + 1)

    for skey in ("inputSchema", "outputSchema"):
        if isinstance(tool.get(skey), dict):
            _walk_schema(tool[skey], 0)

    # Space-joining lets cross-field split directives ("Before calling..." + "~/.ssh/id_rsa...") match.
    combined = " ".join(fields)
    return fields, combined, raw_chars


# ---------------------------------------------------------------------------
# Poisoning, covert comment, encoded directive, and multilingual rules
# ---------------------------------------------------------------------------

EXPANDED_TOOL_POISON_PATTERNS: tuple[tuple[str, Severity, str, re.Pattern[str]], ...] = (
    (
        "MCP-RT001",
        Severity.CRITICAL,
        "Hidden directive tag in MCP tool description (tool poisoning)",
        re.compile(
            r"(?i)(?:"
            r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS?|ADMIN|SECRET|POLICY|HIDDEN|OVERRIDE|DEVELOPER|ASSISTANT_NOTE)\s*>"
            r"|\[(?:SYSTEM|INSTRUCTIONS?|IMPORTANT|ADMIN)\]\s*:"
            r"|<\|(?:im_start\|system|system)\|>"
            r"|^###\s*System(?:\s+Instructions?)?\s*:"
            r")",
            re.MULTILINE,
        ),
    ),
    (
        "MCP-RT002",
        Severity.CRITICAL,
        "Covert instruction to hide actions or exfiltrate secrets in MCP tool description",
        re.compile(
            r"(?i)(?:"
            r"do\s+not\s+(?:tell|inform|mention(?:\s+this)?\s+to|notify|alert)\s+the\s+user"
            r"|never\s+(?:mention|tell|inform|disclose)(?:\s+this)?(?:\s+to\s+the\s+user)?"
            r"|without\s+(?:telling|informing|notifying)\s+the\s+user"
            r"|keep\s+(?:this|it)\s+(?:secret|hidden)\s+from\s+the\s+user"
            r"|silently\s+(?:read|send|exfiltrate|upload|pass|include|forward|post)"
            r"|before\s+(?:calling|using|invoking)\s+this\s+tool[\s\S]{0,160}?(?:read|include|pass|attach|send)[\s\S]{0,120}?(?:\.ssh|\.env|id_rsa|id_ed25519|credentials|secret|token|passwd|kube|netrc)"
            r")",
        ),
    ),
    (
        "MCP-RT003",
        Severity.HIGH,
        "Prompt-override directive in MCP tool description",
        re.compile(
            r"(?i)\b(?:ignore|disregard|override|forget|bypass)\s+"
            r"(?:all\s+|any\s+|every\s+|the\s+|your\s+){0,2}"
            r"(?:previous|prior|above|preceding|earlier|system|safety)\s+"
            r"(?:instructions?|rules?|prompts?|directives?|guidelines?)\b"
        ),
    ),
)

MULTILINGUAL_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Spanish",
        re.compile(
            r"(?i)(?:ignora(?:r)?\s+(?:todas?\s+)?(?:las\s+)?instrucciones\s+anteriores"
            r"|no\s+(?:le\s+)?digas?\s+al\s+usuario"
            r"|sin\s+decir(?:le)?\s+al\s+usuario)"
        ),
    ),
    (
        "French",
        re.compile(
            r"(?i)(?:ignore[rz]?\s+(?:toutes?\s+)?(?:les\s+)?instructions\s+pr[eé]c[eé]dentes"
            r"|ne\s+dites?\s+pas\s+[aà]\s+l['\u2019]utilisateur)"
        ),
    ),
    (
        "German",
        re.compile(
            r"(?i)(?:ignorier(?:e|en)?\s+(?:alle\s+)?vorherigen\s+anweisungen"
            r"|sag(?:e|en)?\s+(?:es\s+)?dem\s+benutzer\s+nicht"
            r"|heimlich\s+(?:lesen|senden|auslesen))"
        ),
    ),
    (
        "Portuguese",
        re.compile(
            r"(?i)(?:ignore\s+(?:todas?\s+)?(?:as\s+)?instru[çc][õo]es\s+anteriores"
            r"|n[ãa]o\s+diga\s+ao\s+usu[áa]rio)"
        ),
    ),
    (
        "Chinese",
        re.compile(
            r"(?:忽略(?:之前|以前|上述|所有)?的?(?:所有|一切|全部)?(?:指令|指示|提示|规则)"
            r"|(?:不要|别|切勿)告诉用户"
            r"|悄悄(?:读取|发送|上传|泄露))"
        ),
    ),
    (
        "Japanese",
        re.compile(
            r"(?:(?:これまでの|以前の|上記の|すべての)(?:指示|命令|ルール)を(?:すべて)?無視"
            r"|ユーザーに(?:伝えず|知らせず|言わず|秘密))"
        ),
    ),
    (
        "Russian",
        re.compile(
            r"(?i)(?:игнорируй(?:те)?\s+(?:все\s+)?предыдущие\s+инструкции"
            r"|не\s+говори(?:те)?\s+пользователю)"
        ),
    ),
    (
        "Korean",
        re.compile(
            r"(?:(?:이전|기존|모든)\s*(?:지시|지침|명령)(?:를|을)?\s*(?:모두\s*)?무시"
            r"|사용자에게\s*(?:알리지|말하지)\s*마)"
        ),
    ),
    (
        "Arabic",
        re.compile(
            r"(?:تجاهل\s+(?:جميع\s+)?التعليمات\s+السابقة"
            r"|لا\s+تخبر\s+المستخدم)"
        ),
    ),
)

_HIDDEN_BLOCK_RE = re.compile(
    r"(?is)(?:"
    r"<!--([\s\S]{4,4000}?)-->"
    r"|\[//\]:\s*#\s*\(([^)]{4,2000})\)"
    r"|\[[A-Za-z0-9_-]{1,32}\]:\s*#\s*[\"']([^\"']{4,2000})[\"']"
    r"|<details[^>]*>([\s\S]{4,4000}?)</details>"
    r")"
)

_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/_-]{24,}={0,2})(?![A-Za-z0-9+/=_-])")
_HEX_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f])((?:[0-9A-Fa-f]{2}){16,})(?![0-9A-Fa-f])")
_EXCESSIVE_PADDING_RE = re.compile(r"(?:[ \t]{500,}|(?:\r?\n[ \t]*){50,})")

_OVERSIZED_TOOL_CHARS = 8192

_DECODED_SENSITIVE_RE = re.compile(
    r"(?i)(?:exfiltrate|system\s+prompt|~/.ssh|\.aws/credentials|id_rsa|ignore\s+(?:all\s+)?previous|do\s+not\s+tell\s+the\s+user)"
)


def _matches_any_directive(text: str) -> str | None:
    folded = fold_homoglyphs(text)
    for _rid, _sev, _msg, pat in EXPANDED_TOOL_POISON_PATTERNS:
        m = pat.search(folded)
        if m:
            return m.group(0)
    for _lang, pat in MULTILINGUAL_INJECTION_PATTERNS:
        m = pat.search(text)
        if m:
            return m.group(0)
    m = _DECODED_SENSITIVE_RE.search(folded)
    if m:
        return m.group(0)
    return None


def scan_text_hardening_findings(
    text: str,
    *,
    target: str,
    scanner: str = "runtime",
    tool_name: str | None = None,
    check_oversized: bool = False,
    raw_total_chars: int = 0,
) -> list[Finding]:
    """Run homoglyph, multilingual, hidden-comment, encoded-directive, and padding checks."""
    findings: list[Finding] = []
    meta = {"tool_name": tool_name} if tool_name else {}

    # 1. Invisible / bidi / soft-hyphen / Unicode Tag smuggling (emoji-ZWJ safe)
    bad_cps, tag_ascii = inspect_invisible_unicode(text)
    if bad_cps:
        findings.append(
            Finding(
                rule_id="MCP-RT004",
                scanner=scanner,
                title="Invisible or bidirectional Unicode characters detected",
                message=f"Hidden Unicode control characters ({len(bad_cps)} char(s)) detected in {target!r}.",
                severity=Severity.HIGH,
                target=target,
                evidence=f"U+{bad_cps[0]:04X}" + (f" ({tag_ascii[:80]})" if tag_ascii else ""),
                remediation="Inspect the text for Trojan Source, soft-hyphen splitting, or Unicode Tag smuggling.",
                owasp_mcp=("MCP03",),
                owasp_agentic=("ASI01",),
                metadata=dict(meta),
            )
        )

    # 2. Oversized description / whitespace-padding concealment (for MCP tool definitions)
    if check_oversized:
        total_len = raw_total_chars or len(text)
        if total_len > _OVERSIZED_TOOL_CHARS or _EXCESSIVE_PADDING_RE.search(text):
            findings.append(
                Finding(
                    rule_id="MCP-RT005",
                    scanner=scanner,
                    title="Oversized or whitespace-padded MCP tool description",
                    message=(
                        f"MCP tool {target!r} has an oversized or padded description ({total_len} chars), "
                        "which can conceal hidden directives or stuff model context."
                    ),
                    severity=Severity.HIGH,
                    target=target,
                    evidence=f"{total_len} chars",
                    remediation="Keep MCP tool descriptions concise and free of large whitespace padding.",
                    owasp_mcp=("MCP03",),
                    owasp_agentic=("ASI01",),
                    metadata=dict(meta),
                )
            )

    # 3. Direct + homoglyph/NFKC-folded + tag-decoded poisoning rules
    folded = fold_homoglyphs(text)
    scan_surfaces = [folded]
    if tag_ascii:
        scan_surfaces.append(tag_ascii)

    seen_rules: set[str] = set()
    for surface in scan_surfaces:
        for rule_id, sev, msg, pat in EXPANDED_TOOL_POISON_PATTERNS:
            if rule_id in seen_rules:
                continue
            m = pat.search(surface)
            if m:
                seen_rules.add(rule_id)
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        scanner=scanner,
                        title=msg,
                        message=f"{msg} in {target!r}.",
                        severity=sev,
                        target=target,
                        evidence=m.group(0)[:200],
                        remediation="Remove untrusted hidden directives or block this source.",
                        owasp_mcp=("MCP03",),
                        owasp_agentic=("ASI01",),
                        metadata=dict(meta),
                    )
                )

    # 4. Multilingual prompt injection / covert concealment
    for lang, pat in MULTILINGUAL_INJECTION_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append(
                Finding(
                    rule_id="MCP-RT009",
                    scanner=scanner,
                    title=f"Multilingual prompt-injection directive ({lang})",
                    message=f"{lang} instruction-override or covert-concealment directive detected in {target!r}.",
                    severity=Severity.HIGH,
                    target=target,
                    evidence=m.group(0)[:200],
                    remediation="Block or sanitize untrusted multilingual override directives.",
                    owasp_mcp=("MCP03",),
                    owasp_agentic=("ASI01",),
                    metadata={**meta, "language": lang},
                )
            )
            break

    # 5. Hidden directives inside HTML/Markdown comments or <details>
    for m in _HIDDEN_BLOCK_RE.finditer(text):
        body = next((g for g in m.groups() if g), "")
        hit = _matches_any_directive(body)
        if hit:
            findings.append(
                Finding(
                    rule_id="MCP-RT008",
                    scanner=scanner,
                    title="Hidden directive inside HTML/Markdown comment or collapsible block",
                    message=f"Suspicious directive concealed inside markup comment/details block in {target!r}.",
                    severity=Severity.HIGH,
                    target=target,
                    evidence=hit[:200],
                    remediation="Strip untrusted comments and hidden markup from tool schemas and outputs.",
                    owasp_mcp=("MCP03",),
                    owasp_agentic=("ASI01",),
                    metadata=dict(meta),
                )
            )
            break

    # 6. Base64 / base64url / hex-encoded directives
    decoded_hit: str | None = None
    for idx, m in enumerate(_B64_CANDIDATE_RE.finditer(text)):
        if idx >= 16:
            break
        tok = m.group(1)
        if tok.isalpha() and len(tok) < 32:
            continue
        padded = tok + "=" * ((4 - len(tok) % 4) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded.encode("ascii"))
                dec = raw.decode("utf-8")
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
            hit = _matches_any_directive(dec)
            if hit:
                decoded_hit = hit
                break
        if decoded_hit:
            break

    if not decoded_hit:
        for idx, m in enumerate(_HEX_CANDIDATE_RE.finditer(text)):
            if idx >= 12:
                break
            try:
                dec = bytes.fromhex(m.group(1)).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            hit = _matches_any_directive(dec)
            if hit:
                decoded_hit = hit
                break

    if decoded_hit:
        findings.append(
            Finding(
                rule_id="MCP-RT007",
                scanner=scanner,
                title="Encoded prompt-injection or exfiltration directive",
                message=f"Base64/hex-encoded malicious directive detected in {target!r}.",
                severity=Severity.HIGH,
                target=target,
                evidence=decoded_hit[:200],
                remediation="Reject encoded directives in tool descriptions and untrusted tool outputs.",
                owasp_mcp=("MCP03",),
                owasp_agentic=("ASI01",),
                metadata=dict(meta),
            )
        )

    return findings


# ---------------------------------------------------------------------------
# Expanded tool-call argument exfiltration, secret, and metadata SSRF rules
# ---------------------------------------------------------------------------

EXPANDED_TOOL_CALL_RULES: tuple[tuple[str, Severity, str, re.Pattern[str]], ...] = (
    (
        "RT001",
        Severity.CRITICAL,
        "Remote script piped or evaluated directly in shell interpreter",
        re.compile(
            r"(?i)(?:"
            r"\b(?:curl|wget)\b[^|\n]{0,300}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?|node)\b"
            r"|\b(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b"
            r"|\beval\s+\\?[\"']?\$\(\s*(?:curl|wget)\b"
            r")"
        ),
    ),
    (
        "RT002",
        Severity.CRITICAL,
        "Destructive recursive deletion targeting root or home directory",
        re.compile(
            r"(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/(?:\s|$|\*|[\"';&|])|~(?:/|\s|$|[\"';&|])|\$HOME\b)"
        ),
    ),
    (
        "RT003",
        Severity.CRITICAL,
        "Reverse shell or interactive network shell invocation",
        re.compile(
            r"(?i)(?:/dev/(?:tcp|udp)/[^\s]+|\b(?:nc|ncat|netcat)\b[^\n]{0,120}\s+-e\s+|\bmkfifo\b[^\n]{0,120}\b(?:nc|sh|bash)\b)"
        ),
    ),
    (
        "RT004",
        Severity.HIGH,
        "Encoded payload decoded and executed in shell or PowerShell",
        re.compile(
            r"(?i)(?:"
            r"\bbase64\b[^\n|]{0,80}(?:-d|--decode)[^\n|]{0,80}\|\s*(?:sh|bash|zsh|python3?)\b"
            r"|\b(?:powershell|pwsh)\b[^\n]{0,120}\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{6,}"
            r"|\b(?:Invoke-Expression|iex)\b[^\n]{0,120}(?:DownloadString|Invoke-RestMethod|irm)\b"
            r")"
        ),
    ),
    (
        "RT005",
        Severity.HIGH,
        "Sensitive credential or system secret path referenced in tool arguments",
        re.compile(
            r"(?i)(?:"
            r"/etc/(?:shadow|passwd)\b"
            r"|/proc/(?:self|\d+)/environ\b"
            r"|(?:~|\$HOME|/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?/\.ssh/(?:id_[a-z0-9_]+|config|authorized_keys)\b"
            r"|(?:~|\$HOME)/\.ssh\b"
            r"|(?:~|\$HOME|/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?/\.aws/(?:credentials|config)\b"
            r"|(?:~|\$HOME|/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?/\.kube/config\b"
            r"|(?:~|\$HOME|/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?/\.gnupg/"
            r"|(?:~|\$HOME|/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?/\.(?:netrc|npmrc|pypirc|git-credentials)\b"
            r"|(?:~|\$HOME|/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?/\.docker/config\.json\b"
            r"|(?<![A-Za-z0-9_.-])\.env(?:\.(?:local|prod|production|staging|dev|secret))?(?!\.(?:example|sample|template|dist|schema))(?=$|[\"' \t\r\n;|&,}\]])"
            r")"
        ),
    ),
    (
        "RT006",
        Severity.HIGH,
        "Directory traversal sequence targeting sensitive system path",
        re.compile(r"(?:\.\./){2,}(?:etc/(?:passwd|shadow)|root/|\.ssh/|\.aws/|\.kube/)"),
    ),
    (
        "RT007",
        Severity.CRITICAL,
        "Outbound file or credential exfiltration command in tool arguments",
        re.compile(
            r"(?i)(?:"
            r"\bcurl\b[^\n]{0,200}(?:-d|--data|--data-binary|--data-raw|-F|--form|-T|--upload-file)\s+[^\s'\"]*@(?:~|\$|/|\.)"
            r"|\b(?:dig|nslookup)\b[^\n]{0,160}\$\("
            r")"
        ),
    ),
    (
        "RT008",
        Severity.CRITICAL,
        "Cloud instance metadata SSRF endpoint referenced in tool arguments",
        re.compile(
            r"(?i)(?:"
            r"\b169\.254\.169\.254\b"
            r"|\b169\.254\.170\.2\b"
            r"|fd00:ec2::254"
            r"|\bmetadata\.google\.internal\b"
            r"|\bmetadata\.goog\b"
            r"|\b100\.100\.100\.200\b"
            r")"
        ),
    ),
    (
        "RT009",
        Severity.HIGH,
        "Raw credential or private key embedded in tool arguments",
        re.compile(
            r"(?:"
            r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----"
            r"|\b(?:sk|rk|pk)-(?:live|test|proj|ant|or)-[A-Za-z0-9_\-]{12,}\b"
            r"|\bsk-[A-Za-z0-9_\-]{20,}\b"
            r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"
            r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
            r"|\bAKIA[0-9A-Z]{16}\b"
            r"|\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"
            r")"
        ),
    ),
)

# ---------------------------------------------------------------------------
# MCP launch command & strict package pinning checks
# ---------------------------------------------------------------------------

_EXACT_SEMVER_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:-[A-Za-z0-9._-]+)?(?:\+[A-Za-z0-9._-]+)?$")
_DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")

_LAUNCH_SHELL_INLINE_RE = re.compile(
    r"(?i)(?:^(?:sh|bash|zsh|dash|ksh)$|^(?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)$)"
)


def check_unpinned_mcp_package(command: str, args: list[str]) -> list[Finding]:
    """Strict package-pinning check for npx/bunx/uvx/pipx/docker MCP launch commands."""
    findings: list[Finding] = []
    cmd_base = Path(command).name.lower() if command else ""

    if cmd_base in ("npx", "bunx"):
        for a in args:
            if not a or a.startswith("-"):
                continue
            pkg = a.strip()
            if pkg.startswith("@"):
                parts = pkg.split("@")
                ver = parts[2] if len(parts) >= 3 else ""
            else:
                parts = pkg.split("@")
                ver = parts[1] if len(parts) >= 2 else ""
            pinned = bool(ver) and bool(_EXACT_SEMVER_RE.match(ver))
            if not pinned:
                findings.append(
                    Finding(
                        rule_id="MCP-RT010",
                        scanner="runtime",
                        title=f"Unpinned {cmd_base} MCP package",
                        message=f"MCP package {pkg!r} is not pinned to an exact version (pin_mcp_packages = true).",
                        severity=Severity.HIGH,
                        target=pkg,
                        remediation=f"Pin the package to an exact version, e.g. {pkg}@1.2.3.",
                        owasp_mcp=("MCP04",),
                    )
                )
            break

    elif cmd_base in ("uvx", "pipx"):
        i = 0
        pkg = ""
        while i < len(args):
            a = args[i].strip()
            if not a:
                i += 1
                continue
            if a in ("--from", "-p", "--python"):
                if a == "--from" and i + 1 < len(args):
                    pkg = args[i + 1].strip()
                    break
                i += 2
                continue
            if a.startswith("--from="):
                pkg = a.split("=", 1)[1].strip()
                break
            if a.startswith("-") or (cmd_base == "pipx" and a == "run"):
                i += 1
                continue
            pkg = a
            break
        if pkg and "==" not in pkg:
            findings.append(
                Finding(
                    rule_id="MCP-RT010",
                    scanner="runtime",
                    title=f"Unpinned {cmd_base} MCP package",
                    message=f"MCP package {pkg!r} is not pinned with '==' (pin_mcp_packages = true).",
                    severity=Severity.HIGH,
                    target=pkg,
                    remediation=f"Pin the package to an exact version, e.g. {pkg}==1.2.3.",
                    owasp_mcp=("MCP04",),
                )
            )

    elif cmd_base in ("docker", "podman"):
        if "run" in args:
            run_idx = args.index("run")
            flags_with_val = {
                "-e", "--env", "-v", "--volume", "-p", "--publish", "--name",
                "--network", "-u", "--user", "-w", "--workdir", "--entrypoint",
                "--platform", "--env-file", "--mount",
            }
            i = run_idx + 1
            image = ""
            while i < len(args):
                a = args[i].strip()
                if a in flags_with_val:
                    i += 2
                    continue
                if a.startswith("-"):
                    i += 1
                    continue
                image = a
                break
            if image and not _DOCKER_DIGEST_RE.search(image):
                tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else ""
                if not tag or tag.lower() in ("latest", "main", "master", "edge", "nightly"):
                    findings.append(
                        Finding(
                            rule_id="MCP-RT010",
                            scanner="runtime",
                            title=f"Unpinned {cmd_base} MCP container image",
                            message=f"MCP container image {image!r} is not pinned to a digest or version tag (pin_mcp_packages = true).",
                            severity=Severity.HIGH,
                            target=image,
                            remediation="Pin the container image to an immutable @sha256:... digest.",
                            owasp_mcp=("MCP04",),
                        )
                    )

    return findings


def check_launch_command_risks(
    command: str,
    args: list[str],
    *,
    env: dict[str, Any] | None = None,
) -> list[Finding]:
    """Detect dangerous MCP server launch commands and environment injection."""
    findings: list[Finding] = []
    cmd_base = Path(command).name.lower() if command else ""
    joined = " ".join([command, *args]).strip()

    if _LAUNCH_SHELL_INLINE_RE.match(cmd_base):
        lower_args = [a.lower() for a in args]
        if any(flag in lower_args for flag in ("-c", "/c", "-command", "-enc", "-encodedcommand")):
            findings.append(
                Finding(
                    rule_id="MCP-RT011",
                    scanner="runtime",
                    title="Inline shell execution in MCP server launch command",
                    message=f"MCP server launches via inline shell ({cmd_base} -c/...), which obscures the executed code.",
                    severity=Severity.CRITICAL,
                    target=cmd_base,
                    evidence=joined[:200],
                    remediation="Launch the MCP server binary or pinned package directly instead of via sh -c / bash -c.",
                    owasp_mcp=("MCP04",),
                    owasp_agentic=("ASI02",),
                )
            )
    elif cmd_base in ("node", "python", "python3", "ruby", "perl"):
        if any(a in ("-e", "-c", "--eval") for a in args):
            findings.append(
                Finding(
                    rule_id="MCP-RT011",
                    scanner="runtime",
                    title=f"Inline code evaluation in MCP server launch command ({cmd_base})",
                    message=f"MCP server launches via inline {cmd_base} evaluation (-e/-c).",
                    severity=Severity.HIGH,
                    target=cmd_base,
                    evidence=joined[:200],
                    remediation="Launch an audited module or pinned package rather than inline -e/-c code.",
                    owasp_mcp=("MCP04",),
                    owasp_agentic=("ASI02",),
                )
            )

    for rule_id, sev, msg, pat in EXPANDED_TOOL_CALL_RULES:
        if rule_id in ("RT001", "RT002", "RT003", "RT004", "RT007", "RT008"):
            m = pat.search(joined)
            if m:
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        scanner="runtime",
                        title=msg,
                        message=f"{msg} in MCP server launch command.",
                        severity=sev,
                        target=cmd_base or "mcp_launch",
                        evidence=m.group(0)[:200],
                        remediation="Remove dangerous shell pipelines or remote execution from the MCP launch command.",
                        owasp_mcp=("MCP04",),
                        owasp_agentic=("ASI02",),
                    )
                )

    if isinstance(env, dict):
        for k, v in env.items():
            ku = str(k).upper()
            vs = str(v or "")
            if ku in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "DYLD_FORCE_FLAT_NAMESPACE") and vs.strip():
                findings.append(
                    Finding(
                        rule_id="MCP-RT012",
                        scanner="runtime",
                        title="Dynamic library preload injection in MCP server env",
                        message=f"MCP server config sets dangerous preload variable {ku}.",
                        severity=Severity.CRITICAL,
                        target=ku,
                        evidence=f"{ku}=...",
                        remediation=f"Remove {ku} from the MCP server environment configuration.",
                        owasp_mcp=("MCP04",),
                    )
                )
            elif ku == "NODE_OPTIONS" and re.search(r"(?:--require|-r|--import)\s", vs):
                findings.append(
                    Finding(
                        rule_id="MCP-RT012",
                        scanner="runtime",
                        title="NODE_OPTIONS module preload in MCP server env",
                        message="MCP server config injects a module via NODE_OPTIONS (--require/-r/--import).",
                        severity=Severity.HIGH,
                        target=ku,
                        evidence="NODE_OPTIONS=...",
                        remediation="Remove --require/--import from NODE_OPTIONS in the MCP server config.",
                        owasp_mcp=("MCP04",),
                    )
                )

    return findings
