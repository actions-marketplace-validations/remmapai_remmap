"""Markdown renderers for triage, clock, and draft results."""

from __future__ import annotations

from typing import Any


def _footer(result: dict[str, Any]) -> list[str]:
    return ["", "---", "", f"_{result['source_note']}_", "", f"**{result['disclaimer']}**", ""]


def triage_markdown(r: dict[str, Any]) -> str:
    lines = [
        f"# CRA Article 14 triage: {r['kind']}",
        "",
        f"**Verdict:** `{r['verdict']}`",
        "",
        "## Statutory basis",
        "",
        *[f"- {b}" for b in r["statutory_basis"]],
        "",
        "## Reasons",
        "",
        *([f"- {x}" for x in r["reasons"]] or ["- None"]),
    ]
    if r.get("open_questions"):
        lines += ["", "## Open questions", "", *[f"- {q}" for q in r["open_questions"]]]
    if r.get("cve"):
        lines += ["", f"**CVE:** {r['cve']}"]
    if r.get("feed_checks"):
        lines += ["", "## Feed checks", "", "| Feed | Status | Known exploited |", "|---|---|---|"]
        for f in r["feed_checks"]:
            lines.append(f"| {f.get('feed')} | {f.get('status')} | {f.get('known_exploited', 'n/a')} |")
    lines += ["", f"## Timeline ({r['timeline_reference']})", "", "| Stage | Basis | Due |", "|---|---|---|"]
    for d in r["timeline"]:
        lines.append(f"| {d['stage']} | {d['basis']} | {d['due']} |")
    lines += _footer(r)
    return "\n".join(lines)


def clock_markdown(r: dict[str, Any]) -> str:
    lines = [
        f"# CRA Article 14 reporting clock: {r['kind']}",
        "",
        f"- Aware at (UTC): {r['aware_at_utc']}",
        f"- Now (UTC): {r['now_utc']}",
        f"- Overall status: **{r['overall_status']}**",
        "",
        "| Stage | Basis | Due (UTC) | Status | Hours remaining |",
        "|---|---|---|---|---|",
    ]
    for d in r["deadlines"]:
        rem = "" if d["hours_remaining"] is None else d["hours_remaining"]
        lines.append(f"| {d['stage']} | {d['basis']} | {d['due_at_utc'] or 'pending'} | {d['status']} | {rem} |")
    extra = [d["note"] for d in r["deadlines"] if d.get("note")]
    if extra or r["notes"]:
        lines += ["", "## Notes", "", *[f"- {n}" for n in extra + r["notes"]]]
    lines += _footer(r)
    return "\n".join(lines)


def draft_markdown(r: dict[str, Any]) -> str:
    h = r["header"]
    lines = [
        f"# CRA Article 14 notification draft: {r['kind']}",
        "",
        f"**Notification type:** {r['notification_type']}",
        "",
        f"- Product name: {h['product_name']}",
        f"- Product version: {h['product_version']}",
        f"- Awareness timestamp (UTC): {h['aware_at_utc']}",
        f"- CVE IDs: {', '.join(h['cve_ids']) or '[to be completed]'}",
        f"- Advisory IDs: {', '.join(h['advisory_ids']) or '[to be completed]'}",
        f"- Summary: {h['summary']}",
    ]
    for s in r["sections"]:
        lines += ["", f"## {s['title']} ({s['basis']})", ""]
        for f in s["fields"]:
            lines.append(f"- **{f['label']}:** {f['value']}")
    if r.get("deadlines"):
        lines += ["", "## Deadlines (UTC)", "", "| Stage | Basis | Due |", "|---|---|---|"]
        for d in r["deadlines"]:
            lines.append(f"| {d['stage']} | {d['basis']} | {d['due_at_utc'] or 'pending'} |")
    lines += ["", "## Submission", "", f"- {r['recipients']}", f"- {r['user_information']}", f"- {r['platform_note']}"]
    lines += _footer(r)
    return "\n".join(lines)
