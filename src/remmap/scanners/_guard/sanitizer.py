"""Deterministic sanitization and redaction for flagged text."""

from __future__ import annotations

from .normalizer import strip_invisible_unicode
from .types import Finding

REDACTION_PLACEHOLDER = "[REDACTED_BY_REMMAP_GUARD]"


def sanitize_text(text: str, findings: list[Finding]) -> str:
    """Remove invisible smuggling Unicode and redact matched unsafe spans.

    Spans are merged and replaced from right to left so offsets stay valid.
    """
    spans: list[tuple[int, int]] = []
    text_len = len(text)
    for finding in findings:
        if finding.start is not None and finding.end is not None:
            start = max(0, min(finding.start, text_len))
            end = max(start, min(finding.end, text_len))
            if end > start:
                spans.append((start, end))

    if spans:
        spans.sort(key=lambda pair: (pair[0], pair[1]))
        merged: list[tuple[int, int]] = [spans[0]]
        for start, end in spans[1:]:
            prev_start, prev_end = merged[-1]
            if start <= prev_end:
                merged[-1] = (prev_start, max(prev_end, end))
            else:
                merged.append((start, end))

        parts: list[str] = []
        cursor = 0
        for start, end in merged:
            parts.append(text[cursor:start])
            parts.append(REDACTION_PLACEHOLDER)
            cursor = end
        parts.append(text[cursor:])
        cleaned = "".join(parts)
    else:
        cleaned = text

    return strip_invisible_unicode(cleaned)
