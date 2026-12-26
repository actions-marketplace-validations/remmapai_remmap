"""RemMap unified CLI entrypoint."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from remmap import __version__
from remmap.formatters import SUPPORTED_FORMATS, format_result
from remmap.rules import list_rules
from remmap.scanners import (
    scan_api,
    scan_auto,
    scan_infra,
    scan_mcp,
    scan_model,
    scan_site,
    scan_skill,
    scan_snowflake,
    scan_trace,
)

FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "none")


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-f",
        "--format",
        choices=SUPPORTED_FORMATS,
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="none",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: none).",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Write formatted output to a file path instead of stdout.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap",
        description="RemMap — Unified AI, MCP, Agentic & Snowflake Security CLI.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    sub = parser.add_subparsers(dest="subcommand", required=True)

    path_commands = [
        ("scan", "Auto-detect and run all applicable RemMap scanners on a path."),
        ("snowflake", "Audit Snowflake SQL/DDL, Terraform, Cortex, Managed MCP & ACCOUNT_USAGE posture."),
        ("mcp", "Audit MCP server/client configs, OAuth/PKCE, Origin, SSRF & tool manifests."),
        ("skill", "Audit AI agent skills, SKILL.md, .cursorrules & prompt-injection risks."),
        ("model", "Audit ML model artifacts (pickle, safetensors, GGUF, ONNX, Keras, HF configs)."),
        ("trace", "Audit AI agent traces & OTLP spans for prompt injection, PII & exfiltration."),
        ("api", "Audit OpenAPI / Swagger specifications for auth, SSRF & webhook risks."),
        ("infra", "Audit GitHub Actions, Kubernetes, Terraform, Dockerfiles, TLS & network configs."),
    ]
    for name, help_text in path_commands:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("target", nargs="?", default=".", help="File or directory to scan (default: .).")
        _add_common_flags(p)

    p_site = sub.add_parser("site", help="Audit a public URL for agent-readiness and security headers.")
    p_site.add_argument("url", help="Public http(s) URL or domain to check.")
    _add_common_flags(p_site)

    p_rules = sub.add_parser("rules", help="List built-in RemMap security rules and OWASP mappings.")
    p_rules.add_argument("--scanner", default=None, help="Filter rules by scanner name.")
    p_rules.add_argument("-f", "--format", choices=("text", "json"), default="text")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.subcommand == "rules":
        rules = list_rules(args.scanner)
        if args.format == "json":
            data = [
                {
                    "rule_id": r.rule_id,
                    "scanner": r.scanner,
                    "severity": r.severity.value,
                    "title": r.title,
                    "cwe": list(r.cwe),
                    "owasp_agentic": list(r.owasp_agentic),
                    "owasp_mcp": list(r.owasp_mcp),
                    "help_uri": r.help_uri,
                }
                for r in rules
            ]
            sys.stdout.write(json.dumps(data, indent=2) + "\n")
        else:
            for r in rules:
                tags = list(r.owasp_agentic) + list(r.owasp_mcp) + list(r.cwe)
                tag_s = f" [{', '.join(tags)}]" if tags else ""
                sys.stdout.write(f"{r.rule_id} ({r.severity.value.upper():8s}) [{r.scanner}] {r.title}{tag_s}\n")
        return 0

    dispatch = {
        "scan": scan_auto,
        "snowflake": scan_snowflake,
        "mcp": scan_mcp,
        "skill": scan_skill,
        "model": scan_model,
        "trace": scan_trace,
        "api": scan_api,
        "infra": scan_infra,
    }

    if args.subcommand == "site":
        result = scan_site(args.url)
    else:
        result = dispatch[args.subcommand](args.target)

    rendered = format_result(result, args.format)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if result.errors and not result.findings and result.files_scanned == 0:
        return 2
    if result.should_fail(args.fail_on):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
