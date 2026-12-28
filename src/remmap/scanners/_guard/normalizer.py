"""Inspection and decoding helpers for hidden and obfuscated payloads."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass

# Zero-width and invisible formatting characters commonly used for smuggling.
ZERO_WIDTH_CHARS = frozenset({
    "\u200b",  # ZERO WIDTH SPACE
    "\u200c",  # ZERO WIDTH NON-JOINER
    "\u200d",  # ZERO WIDTH JOINER
    "\u2060",  # WORD JOINER
    "\u180e",  # MONGOLIAN VOWEL SEPARATOR
    "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM (suspicious when not at index 0)
    "\u00ad",  # SOFT HYPHEN
})

# Bidirectional override/isolate control characters (Trojan Source / visual spoofing).
BIDI_CONTROL_CHARS = frozenset({
    "\u202a",  # LRE
    "\u202b",  # RLE
    "\u202c",  # PDF
    "\u202d",  # LRO
    "\u202e",  # RLO
    "\u2066",  # LRI
    "\u2067",  # RLI
    "\u2068",  # FSI
    "\u2069",  # PDI
    "\u061c",  # ARABIC LETTER MARK
})

# Base64 candidate tokens (>= 24 chars).
_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")

# Hex candidate tokens: either continuous even-length hex (>= 32 hex chars = 16 bytes)
# or escaped \xNN sequences (>= 12 bytes).
_RAW_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{32,})(?![0-9A-Fa-f])")
_ESCAPED_HEX_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){12,}")

# Invisible HTML and Markdown comments.
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_MD_REF_COMMENT_RE = re.compile(
    r"^\s*\[(?://|comment|hidden)\]:\s*(?:#|<>)\s*\(([^)]+)\)\s*$",
    re.IGNORECASE | re.MULTILINE,
)


@dataclass(frozen=True)
class UnicodeStats:
    """Summary of suspicious invisible/control Unicode characters."""

    zero_width_count: int
    bidi_count: int
    tag_char_count: int
    decoded_tag_text: str


@dataclass(frozen=True)
class DecodedPayload:
    """A decoded hidden payload extracted from text."""

    encoding: str
    raw: str
    decoded: str
    start: int
    end: int


def _is_emoji_codepoint(ch: str) -> bool:
    cp = ord(ch)
    return (
        0x1F300 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or cp == 0xFE0F
    )


def inspect_unicode(text: str) -> UnicodeStats:
    """Inspect text for zero-width smuggling, bidi overrides, and Unicode tag chars."""
    zw_count = 0
    bidi_count = 0
    tag_chars: list[str] = []
    length = len(text)

    for idx, ch in enumerate(text):
        cp = ord(ch)
        if ch in BIDI_CONTROL_CHARS:
            bidi_count += 1
        elif 0xE0000 <= cp <= 0xE007F:
            ascii_cp = cp - 0xE0000
            if 0x20 <= ascii_cp <= 0x7E:
                tag_chars.append(chr(ascii_cp))
            else:
                tag_chars.append("")
        elif ch in ZERO_WIDTH_CHARS:
            if ch == "\ufeff" and idx == 0:
                continue
            if ch == "\u200d":
                prev_emoji = idx > 0 and _is_emoji_codepoint(text[idx - 1])
                next_emoji = idx + 1 < length and _is_emoji_codepoint(text[idx + 1])
                if prev_emoji or next_emoji:
                    continue
            zw_count += 1

    return UnicodeStats(
        zero_width_count=zw_count,
        bidi_count=bidi_count,
        tag_char_count=len(tag_chars),
        decoded_tag_text="".join(tag_chars),
    )


def strip_invisible_unicode(text: str) -> str:
    """Remove zero-width smuggling chars, bidi overrides, and Unicode tag chars."""
    out: list[str] = []
    length = len(text)
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if ch in BIDI_CONTROL_CHARS:
            continue
        if 0xE0000 <= cp <= 0xE007F:
            continue
        if ch in ZERO_WIDTH_CHARS:
            if ch == "\ufeff" and idx == 0:
                out.append(ch)
                continue
            if ch == "\u200d":
                prev_emoji = idx > 0 and _is_emoji_codepoint(text[idx - 1])
                next_emoji = idx + 1 < length and _is_emoji_codepoint(text[idx + 1])
                if prev_emoji or next_emoji:
                    out.append(ch)
                    continue
            continue
        out.append(ch)
    return "".join(out)


def _is_mostly_printable(text: str) -> bool:
    if len(text) < 8:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    if printable / len(text) < 0.85:
        return False
    alpha = sum(1 for ch in text if ch.isalpha())
    return alpha >= 6


def extract_base64_payloads(text: str, limit: int = 16) -> list[DecodedPayload]:
    """Find and safely decode base64 tokens that decode to readable UTF-8 text."""
    results: list[DecodedPayload] = []
    for match in _BASE64_TOKEN_RE.finditer(text):
        if len(results) >= limit:
            break
        token = match.group(1)
        if token.isalpha() and len(token) < 32:
            continue
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            decoded = raw_bytes.decode("utf-8")
        except Exception:
            continue
        if _is_mostly_printable(decoded):
            results.append(
                DecodedPayload(
                    encoding="base64",
                    raw=token,
                    decoded=decoded,
                    start=match.start(1),
                    end=match.end(1),
                )
            )
    return results


def extract_hex_payloads(text: str, limit: int = 16) -> list[DecodedPayload]:
    """Find and safely decode hex-encoded payloads that decode to readable UTF-8 text."""
    results: list[DecodedPayload] = []

    for match in _ESCAPED_HEX_RE.finditer(text):
        if len(results) >= limit:
            break
        raw = match.group(0)
        hex_digits = raw.replace("\\x", "")
        try:
            decoded = bytes.fromhex(hex_digits).decode("utf-8")
        except Exception:
            continue
        if _is_mostly_printable(decoded):
            results.append(
                DecodedPayload(
                    encoding="hex_escaped",
                    raw=raw,
                    decoded=decoded,
                    start=match.start(),
                    end=match.end(),
                )
            )

    for match in _RAW_HEX_RE.finditer(text):
        if len(results) >= limit:
            break
        token = match.group(1)
        if len(token) % 2 != 0:
            continue
        try:
            decoded = bytes.fromhex(token).decode("utf-8")
        except Exception:
            continue
        if _is_mostly_printable(decoded):
            results.append(
                DecodedPayload(
                    encoding="hex",
                    raw=match.group(0),
                    decoded=decoded,
                    start=match.start(),
                    end=match.end(),
                )
            )

    return results


def extract_hidden_comments(text: str) -> list[DecodedPayload]:
    """Extract HTML and Markdown invisible comments."""
    results: list[DecodedPayload] = []
    for match in _HTML_COMMENT_RE.finditer(text):
        body = match.group(1).strip()
        if body:
            results.append(
                DecodedPayload(
                    encoding="html_comment",
                    raw=match.group(0),
                    decoded=body,
                    start=match.start(),
                    end=match.end(),
                )
            )
    for match in _MD_REF_COMMENT_RE.finditer(text):
        body = match.group(1).strip()
        if body:
            results.append(
                DecodedPayload(
                    encoding="markdown_comment",
                    raw=match.group(0),
                    decoded=body,
                    start=match.start(),
                    end=match.end(),
                )
            )
    return results
