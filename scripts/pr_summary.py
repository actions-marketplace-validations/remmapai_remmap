#!/usr/bin/env python3
"""Render the RemMap Markdown findings table for the GitHub Actions step summary.

Usage: python3 scripts/pr_summary.py <remmap-json-output> [scan-exit-code]

Reads the JSON written by ``remmap <subcommand> <target> --format json`` and
prints a small Markdown table. If the scan did not run (exit code other than
0 or 1) or the JSON is missing, unreadable, or has no usable summary, a short
note says the summary is unavailable instead of an all-zero table. The script
always exits 0 so the summary never fails the Action by itself.
"""
from __future__ import annotations

import json
import sys

SEVERITIES = ("critical", "high", "medium", "low", "info", "total")
# remmap exits 0 when clean and 1 when findings meet the fail-on threshold.
RAN_EXIT_CODES = {"0", "1"}
UNAVAILABLE = "RemMap summary unavailable: the scan did not produce results.\n"


def load_summary(path: str) -> dict | None:
    """Return the summary mapping, or None when the JSON is not usable."""
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    summary = data.get("summary")
    if not isinstance(summary, dict):
        return None
    if not any(
        isinstance(summary.get(key), int) and not isinstance(summary.get(key), bool)
        for key in SEVERITIES
    ):
        return None
    return summary


def render(summary: dict) -> str:
    counts = []
    for key in SEVERITIES:
        value = summary.get(key, 0)
        counts.append(str(value if isinstance(value, int) and not isinstance(value, bool) else 0))
    lines = [
        "### RemMap AI Security Summary",
        "",
        "| Critical | High | Medium | Low | Info | Total |",
        "|---:|---:|---:|---:|---:|---:|",
        "| " + " | ".join(counts) + " |",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    path = argv[1] if len(argv) > 1 else ""
    exit_code = argv[2].strip() if len(argv) > 2 else "0"
    summary = load_summary(path) if exit_code in RAN_EXIT_CODES else None
    sys.stdout.write(UNAVAILABLE if summary is None else render(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
