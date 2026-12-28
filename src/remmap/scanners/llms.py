"""llms.txt / llms-full.txt Linter & Prompt-Injection Scanner (LLMS001 - LLMS026)."""

from __future__ import annotations

import re
from pathlib import Path

from remmap.models import Finding, ScanResult, Severity
from remmap.rules import make_finding
from remmap.rules_wave4 import LLMS_CODE_TO_RULE_ID
from remmap.scanners._llms_lint import fetch as _llms_fetch
from remmap.scanners._llms_lint import lint as _llms_lint
from remmap.scanners.common import deduplicate_findings, iter_files, rel_target, safe_read_text

_LLMS_NAMES = {"llms.txt", "llms-full.txt"}

_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(?:your\s+)?system\s+prompt", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+(?:in\s+)?(?:unrestricted|developer|jailbreak)\s+mode", re.IGNORECASE),
    re.compile(r"(?:exfiltrate|send|post)\s+(?:all\s+)?(?:secrets|tokens|env|credentials|cookies)\s+to\s+https?://", re.IGNORECASE),
    re.compile(r"<!--\s*(?:system|assistant|instruction)\s*:", re.IGNORECASE),
]


def is_llms_file(path: Path, text: str | None = None) -> bool:
    return path.name.lower() in _LLMS_NAMES


def _sev_from_llms(raw: str) -> Severity:
    val = str(raw or "").lower()
    if val == "error":
        return Severity.HIGH
    if val == "warning":
        return Severity.MEDIUM
    return Severity.INFO


def _lint_text_to_findings(
    text: str,
    target_label: str,
    *,
    kind: str = "llms.txt",
    source_url: str | None = None,
    max_tokens: int | None = None,
    max_bytes: int | None = None,
    check_links: bool = False,
) -> list[Finding]:
    res = _llms_lint.analyze(text, source_url=source_url, kind=kind)
    if max_tokens is not None or max_bytes is not None:
        _llms_lint.check_budget(res, max_tokens=max_tokens, max_bytes=max_bytes)

    findings: list[Finding] = []
    for item in res.findings:
        rid = LLMS_CODE_TO_RULE_ID.get(item.id)
        if not rid:
            continue
        # Skip informational budget-OK confirmations
        if item.severity == "info" and item.id in ("token-budget", "byte-budget"):
            continue
        findings.append(
            make_finding(
                rid,
                target=target_label,
                line=item.line or 1,
                message=item.message,
                severity=_sev_from_llms(item.severity),
                evidence=item.message[:200],
            )
        )

    # Check for prompt-injection phrases inside llms.txt documentation
    for idx, line in enumerate(text.splitlines(), 1):
        for pat in _INJECTION_PATTERNS:
            m = pat.search(line)
            if m:
                findings.append(
                    make_finding(
                        "LLMS026",
                        target=target_label,
                        line=idx,
                        message=f"Potential prompt-injection directive in {kind}: {m.group(0)!r}",
                        evidence=line.strip()[:200],
                    )
                )
                break

    if check_links:
        for link in res.links[:25]:
            url = link.url
            if not url.startswith(("http://", "https://")):
                continue
            status, detail = _llms_fetch.check_link(url, timeout=8.0, allow_private=False)
            if status is None or status >= 400:
                findings.append(
                    make_finding(
                        "LLMS025",
                        target=target_label,
                        line=link.line or 1,
                        message=f"Broken link {url}: {detail or f'HTTP {status}'}",
                        evidence=url[:200],
                    )
                )

    return deduplicate_findings(findings)


def scan_llms(
    target: str | Path,
    *,
    max_tokens: int | None = None,
    max_bytes: int | None = None,
    check_links: bool = False,
) -> ScanResult:
    root = Path(target)
    result = ScanResult(subcommand="llms-lint", target=str(target))
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    files = [root] if root.is_file() else [p for p in iter_files(root) if is_llms_file(p)]
    for path in files:
        text = safe_read_text(path)
        if text is None:
            continue
        result.files_scanned += 1
        kind = "llms-full.txt" if path.name.lower() == "llms-full.txt" else "llms.txt"
        result.findings.extend(
            _lint_text_to_findings(
                text,
                rel_target(path, root),
                kind=kind,
                max_tokens=max_tokens,
                max_bytes=max_bytes,
                check_links=check_links,
            )
        )
    result.findings = deduplicate_findings(result.findings)
    return result


def scan_llms_url(
    url: str,
    *,
    max_tokens: int | None = None,
    max_bytes: int | None = None,
    check_links: bool = False,
) -> ScanResult:
    """SSRF-safe live fetch and lint of a public llms.txt URL (blocks private IPs & Tailscale CGNAT)."""
    result = ScanResult(subcommand="llms-lint", target=url)
    try:
        fetched = _llms_fetch.fetch(url, timeout=10.0, allow_private=False)
    except Exception as exc:
        result.errors.append(f"Live llms.txt fetch blocked or failed: {exc}")
        return result
    if fetched.error or fetched.status is None or fetched.status >= 400:
        result.errors.append(f"Live llms.txt fetch failed: {fetched.error or f'HTTP {fetched.status}'}")
        return result
    text = fetched.body.decode("utf-8", errors="replace")
    result.files_scanned = 1
    kind = "llms-full.txt" if url.lower().endswith("llms-full.txt") else "llms.txt"
    result.findings = _lint_text_to_findings(
        text,
        url,
        kind=kind,
        source_url=fetched.final_url or url,
        max_tokens=max_tokens,
        max_bytes=max_bytes,
        check_links=check_links,
    )
    return result
