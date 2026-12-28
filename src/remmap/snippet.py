"""In-memory / stdin snippet scanning for pre-install agent and IDE vetting."""

from __future__ import annotations

import tempfile
from pathlib import Path, PurePosixPath

from remmap.models import ScanResult
from remmap.scanners import (
    scan_a2a,
    scan_api,
    scan_auto,
    scan_gateway,
    scan_guardrails,
    scan_infra,
    scan_mcp,
    scan_model,
    scan_optimize,
    scan_skill,
    scan_snowflake,
    scan_dmarc,
    scan_network,
    scan_sbom,
    scan_trace,
)

_SNIPPET_DISPATCH = {
    "scan": scan_auto,
    "optimize": scan_optimize,
    "snowflake": scan_snowflake,
    "mcp": scan_mcp,
    "skill": scan_skill,
    "model": scan_model,
    "trace": scan_trace,
    "api": scan_api,
    "infra": scan_infra,
    "a2a": scan_a2a,
    "gateway": scan_gateway,
    "guardrails": scan_guardrails,
    "sbom": scan_sbom,
    "network": scan_network,
    "dmarc": scan_dmarc,
}

MAX_SNIPPET_BYTES = 2 * 1024 * 1024  # 2 MiB cap for in-memory scanning


def sanitize_virtual_filename(filename: str) -> str:
    """Normalize a virtual relative path and reject traversal or absolute paths."""
    raw = (filename or "stdin.txt").replace("\\", "/").strip()
    if not raw or chr(0) in raw:
        raise ValueError("Invalid virtual filename.")
    p = PurePosixPath(raw)
    if p.is_absolute() or raw.startswith("/"):
        raise ValueError(f"Virtual filename must be relative, got: {filename!r}")
    parts = [part for part in p.parts if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        raise ValueError(f"Path traversal not allowed in virtual filename: {filename!r}")
    return "/".join(parts)


def scan_snippet(
    content: str,
    filename: str = "stdin.txt",
    *,
    subcommand: str = "scan",
) -> ScanResult:
    """Scan an untrusted text snippet in an ephemeral temp directory before writing it to disk."""
    if len(content.encode("utf-8", errors="replace")) > MAX_SNIPPET_BYTES:
        raise ValueError(f"Snippet exceeds {MAX_SNIPPET_BYTES} byte limit.")
    scanner_fn = _SNIPPET_DISPATCH.get(subcommand)
    if scanner_fn is None:
        raise ValueError(f"Unsupported snippet subcommand: {subcommand!r}")

    rel_posix = sanitize_virtual_filename(filename)
    with tempfile.TemporaryDirectory(prefix="remmap-snippet-") as tmpdir:
        root = Path(tmpdir)
        dest = (root / rel_posix).resolve()
        dest.relative_to(root.resolve())  # extra containment guarantee
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")

        result = scanner_fn(str(root))
        result.target = rel_posix
        for f in result.findings:
            f.target = rel_posix
        return result
