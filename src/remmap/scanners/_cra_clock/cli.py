"""Command-line interface for remmap-cra-clock."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Sequence

from . import DISCLAIMER, __version__
from .clock import compute_clock
from .draft import build_draft
from .mcp_server import serve_stdio
from .render import clock_markdown, draft_markdown, triage_markdown
from .triage import triage

EXIT_OK = 0
EXIT_USAGE = 1
EXIT_GATE = 2


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        print(DISCLAIMER, file=sys.stderr)
        raise SystemExit(EXIT_USAGE)


def _add_format(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", choices=["json", "markdown"], default="json", help="Output format (default: json).")
    p.add_argument("--output", "-o", help="Write output to this file instead of stdout.")


def build_parser() -> argparse.ArgumentParser:
    parser = Parser(
        prog="remmap-cra-clock",
        description=(
            "Offline-first helper for EU Cyber Resilience Act (Regulation (EU) 2024/2847) "
            "Article 14 reporting: triage, deadline clock, and notification drafts. " + DISCLAIMER
        ),
    )
    parser.add_argument("--version", action="version", version=f"remmap-cra-clock {__version__}")
    sub = parser.add_subparsers(dest="command", parser_class=Parser)

    t = sub.add_parser("triage", help="Deterministic Article 14 reportability triage.")
    t.add_argument("--kind", required=True, choices=["vulnerability", "incident"])
    t.add_argument("--actively-exploited", action="store_true", help="Vulnerability: mark as actively exploited.")
    t.add_argument("--not-actively-exploited", action="store_true", help="Vulnerability: mark as not actively exploited.")
    t.add_argument("--reliable-evidence", choices=["yes", "no", "unknown"], help="Vulnerability: reliable evidence of exploitation by a malicious actor (Art. 3(42)).")
    t.add_argument("--severe-impact", action="store_true", help="Incident: mark as severe.")
    t.add_argument("--not-severe-impact", action="store_true", help="Incident: mark as not severe.")
    t.add_argument("--affects-protection", choices=["yes", "no", "unknown"], help="Incident: Art. 14(5)(a) criterion.")
    t.add_argument("--malicious-code", choices=["yes", "no", "unknown"], help="Incident: Art. 14(5)(b) criterion.")
    t.add_argument("--cve", help="CVE identifier, e.g. CVE-2026-12345.")
    t.add_argument("--check-feeds", action="store_true", help="Optional live check of the CVE against https://remmap.com/threats.json and CISA KEV (requires --cve). Default is fully offline.")
    _add_format(t)

    c = sub.add_parser("clock", help="Compute Article 14 deadlines in UTC.")
    c.add_argument("--kind", required=True, choices=["vulnerability", "incident"])
    c.add_argument("--aware-at", required=True, help="ISO 8601 time the manufacturer became aware, e.g. 2026-09-11T08:00:00Z.")
    c.add_argument("--fix-available-at", help="Vulnerability: ISO 8601 time a corrective or mitigating measure became available.")
    c.add_argument("--resolved-at", help="Alias for --fix-available-at.")
    c.add_argument("--notified-72h-at", help="Incident: ISO 8601 time the 72-hour incident notification was submitted.")
    c.add_argument("--now", help="ISO 8601 reference time (default: current UTC time).")
    c.add_argument("--warn-within-hours", type=float, help="Mark deadlines due within this many hours as imminent.")
    c.add_argument("--fail-on-overdue", action="store_true", help="Exit 2 if any deadline is overdue.")
    c.add_argument("--fail-on-imminent", action="store_true", help="Exit 2 if any deadline is imminent (uses --warn-within-hours, default 24).")
    _add_format(c)

    d = sub.add_parser("draft", help="Generate a paste-ready Article 14 notification draft.")
    d.add_argument("--kind", required=True, choices=["vulnerability", "incident"])
    d.add_argument("--stage", choices=["early-warning", "notification", "final", "all"], default="all")
    d.add_argument("--product")
    d.add_argument("--product-version")
    d.add_argument("--aware-at")
    d.add_argument("--summary", help="Exploitation or impact summary.")
    d.add_argument("--member-states", help="Comma-separated Member States where the product was made available.")
    d.add_argument("--mitigation-status", help="Mitigation or fix status.")
    d.add_argument("--user-measures", help="Measures users can take.")
    d.add_argument("--cve", action="append", help="CVE ID (repeatable or comma-separated).")
    d.add_argument("--advisory", action="append", help="Advisory ID (repeatable or comma-separated).")
    d.add_argument("--severity")
    d.add_argument("--threat-actor")
    d.add_argument("--root-cause")
    d.add_argument("--malicious-suspected", choices=["yes", "no", "unknown"])
    d.add_argument("--sensitivity")
    d.add_argument("--fix-available-at")
    d.add_argument("--notified-72h-at")
    _add_format(d)
    d.add_argument("--fail-on-overdue", action="store_true", help=argparse.SUPPRESS)

    sub.add_parser("mcp-server", help="Run the stdio JSON-RPC 2.0 MCP server (cra_triage, cra_clock, cra_draft).")
    return parser


def _emit(text: str, output: str | None) -> None:
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")
    else:
        print(text)


def _flag_tri(yes: bool, no: bool, label: str) -> str | None:
    if yes and no:
        raise ValueError(f"--{label} and --not-{label} cannot be combined")
    if yes:
        return "yes"
    if no:
        return "no"
    return None


def run(args: argparse.Namespace) -> tuple[dict[str, Any] | None, str, int]:
    if args.command == "triage":
        result = triage(
            args.kind,
            actively_exploited=_flag_tri(args.actively_exploited, args.not_actively_exploited, "actively-exploited"),
            reliable_evidence=args.reliable_evidence,
            severe_impact=_flag_tri(args.severe_impact, args.not_severe_impact, "severe-impact"),
            affects_protection=args.affects_protection,
            malicious_code=args.malicious_code,
            cve=args.cve,
            check_feeds_live=args.check_feeds,
        )
        text = triage_markdown(result) if args.format == "markdown" else json.dumps(result, indent=2)
        return result, text, EXIT_OK

    if args.command == "clock":
        warn = args.warn_within_hours
        if warn is None and args.fail_on_imminent:
            warn = 24.0
        result = compute_clock(
            args.kind,
            args.aware_at,
            fix_available_at=args.fix_available_at,
            resolved_at=args.resolved_at,
            notified_72h_at=args.notified_72h_at,
            now=args.now,
            warn_within_hours=warn,
        )
        text = clock_markdown(result) if args.format == "markdown" else json.dumps(result, indent=2)
        statuses = {d["status"] for d in result["deadlines"]}
        code = EXIT_OK
        if args.fail_on_overdue and "overdue" in statuses:
            code = EXIT_GATE
        if args.fail_on_imminent and "imminent" in statuses:
            code = EXIT_GATE
        return result, text, code

    if args.command == "draft":
        result = build_draft(
            args.kind,
            stage=args.stage,
            product=args.product,
            product_version=args.product_version,
            aware_at=args.aware_at,
            summary=args.summary,
            member_states=args.member_states,
            mitigation_status=args.mitigation_status,
            user_measures=args.user_measures,
            cve=args.cve,
            advisory=args.advisory,
            severity=args.severity,
            threat_actor=args.threat_actor,
            root_cause=args.root_cause,
            malicious_suspected=args.malicious_suspected,
            sensitivity=args.sensitivity,
            fix_available_at=args.fix_available_at,
            notified_72h_at=args.notified_72h_at,
        )
        text = draft_markdown(result) if args.format == "markdown" else json.dumps(result, indent=2)
        return result, text, EXIT_OK

    raise ValueError(f"Unknown command: {args.command}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        print("\n" + DISCLAIMER)
        return EXIT_USAGE
    if args.command == "mcp-server":
        return serve_stdio()
    try:
        _result, text, code = run(args)
    except (ValueError, OSError) as exc:
        print(f"remmap-cra-clock: error: {exc}", file=sys.stderr)
        print(DISCLAIMER, file=sys.stderr)
        return EXIT_USAGE
    _emit(text, args.output)
    if code == EXIT_GATE:
        print("remmap-cra-clock: deadline gate failed (overdue or imminent).", file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
