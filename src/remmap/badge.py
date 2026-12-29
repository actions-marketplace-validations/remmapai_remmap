"""Opt-in README badge for a project's own remmap scan ('remmap badge').

Produces a Shields.io endpoint document (https://shields.io/badges/endpoint-badge)
that describes the scan result of the repository it is generated in, plus ready
to paste Markdown snippets that link to https://remmap.com.

The badge only ever describes the project that generates it. Nothing is sent
anywhere: the command scans locally and prints or writes JSON.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from remmap.models import ScanResult, Severity

BADGE_LINK = "https://remmap.com"
BADGE_LABEL = "remmap"
DEFAULT_BADGE_PATH = ".remmap/badge.json"
STATIC_MESSAGE = "scanned with remmap"

_THRESHOLDS = ("critical", "high", "medium", "low")


def _rank(name: str) -> int:
    return Severity(name).rank


def summarize_for_badge(result: ScanResult, fail_on: str = "high") -> dict[str, int]:
    """Count findings at or above the threshold, plus the per-severity totals."""
    counts = result.summary()
    threshold = _rank(fail_on)
    at_or_above = 0
    for sev in _THRESHOLDS:
        if _rank(sev) >= threshold:
            at_or_above += int(counts.get(sev, 0))
    return {
        "counted": at_or_above,
        "critical": int(counts.get("critical", 0)),
        "high": int(counts.get("high", 0)),
        "medium": int(counts.get("medium", 0)),
        "low": int(counts.get("low", 0)),
    }


def build_badge(result: ScanResult, fail_on: str = "high") -> dict[str, Any]:
    """Return the Shields.io endpoint document for a scan result."""
    if fail_on not in _THRESHOLDS:
        raise ValueError(f"fail-on must be one of: {', '.join(_THRESHOLDS)}")
    s = summarize_for_badge(result, fail_on)
    n = s["counted"]
    if n == 0:
        message, color = "passing", "brightgreen"
    else:
        message = "1 finding" if n == 1 else f"{n} findings"
        color = "red" if (s["critical"] or (fail_on in ("critical", "high") and s["high"])) else "orange"
        if fail_on in ("medium", "low") and not (s["critical"] or s["high"]):
            color = "yellow"
    return {
        "schemaVersion": 1,
        "label": BADGE_LABEL,
        "message": message,
        "color": color,
    }


def render_badge_json(badge: dict[str, Any]) -> str:
    return json.dumps(badge, indent=2) + "\n"


def static_badge_markdown() -> str:
    return f"[![{STATIC_MESSAGE}](https://img.shields.io/badge/scanned%20with-remmap-blue)]({BADGE_LINK})"


def endpoint_badge_markdown(endpoint_url: str) -> str:
    from urllib.parse import quote

    return f"[![remmap](https://img.shields.io/endpoint?url={quote(endpoint_url, safe='')})]({BADGE_LINK})"


def default_endpoint_url(root: Path) -> str | None:
    """Guess the raw GitHub URL of the committed badge file from the origin remote."""
    import re
    import subprocess

    try:
        url = subprocess.run(
            ["git", "-C", str(root), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$", url)
    if not m:
        return None
    return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/HEAD/{DEFAULT_BADGE_PATH}"


def scan_for_badge(target: str) -> ScanResult:
    """Run the same unified scan and policy handling as 'remmap scan'."""
    from remmap.modules import resolve_modules
    from remmap.policy import apply_policy, load_baseline, load_policy
    from remmap.scanners.auto import scan_auto

    policy = load_policy(target)
    if policy.modules or policy.disable_modules or policy.profile:
        _, allowed = resolve_modules(
            modules=policy.modules,
            disable_modules=policy.disable_modules,
            profile=policy.profile,
        )
        result = scan_auto(target, allowed_scanners=allowed)
    else:
        result = scan_auto(target)
    baseline = set()
    if policy.baseline_path:
        baseline = load_baseline(policy.baseline_path)
    apply_policy(result, policy, baseline_fps=baseline, target_root=target)
    return result
