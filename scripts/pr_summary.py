#!/usr/bin/env python3
"""Render the RemMap Markdown findings table for the GitHub Actions step summary.

Usage: python3 scripts/pr_summary.py <remmap-json-output>

Reads the JSON written by ``remmap <subcommand> <target> --format json`` and
prints a small Markdown table. Missing or unreadable input renders zeros so the
Action never fails because of the summary.
"""
from __future__ import annotations

import json
import sys

SEVERITIES = ("critical", "high", "medium", "low", "info", "total")


def load_summary(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    summary = data.get("summary", {})
    return summary if isinstance(summary, dict) else {}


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
    sys.stdout.write(render(load_summary(path)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
