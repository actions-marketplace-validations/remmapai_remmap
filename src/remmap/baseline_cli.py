"""CLI handlers for 'remmap baseline' and 'remmap rules validate'."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from remmap.baseline import (
    BaselineDiff,
    diff_findings,
    load_baseline_file,
    save_baseline,
)
from remmap.models import Finding, Severity

DEFAULT_BASELINE_NAME = ".remmap-baseline.json"


def _root_for(target: str) -> Path:
    p = Path(target)
    if p.exists():
        return p.parent.resolve() if p.is_file() else p.resolve()
    return Path.cwd().resolve()


def _finding_from_dict(d: dict[str, Any]) -> Finding:
    try:
        sev = Severity(str(d.get("severity", "medium")).lower())
    except ValueError:
        sev = Severity.MEDIUM
    return Finding(
        rule_id=str(d.get("rule_id", "")),
        scanner=str(d.get("scanner", "")),
        title=str(d.get("title", "")),
        message=str(d.get("message", "")),
        severity=sev,
        target=str(d.get("target", "")),
        line=int(d.get("line") or 1),
        evidence=str(d.get("evidence", "")),
        remediation=str(d.get("remediation", "")),
        metadata=dict(d.get("metadata") or {}) if isinstance(d.get("metadata"), dict) else {},
    )


def collect_scan_findings(args: Any) -> tuple[list[Finding] | None, int]:
    """Run the normal scan pipeline and return its post-policy findings."""
    from remmap.cli import main

    target = getattr(args, "target", ".") or "."
    if target == "-":
        sys.stderr.write("Baseline error: stdin target '-' is not supported for baseline commands.\n")
        return None, 2
    if not Path(target).exists():
        sys.stderr.write(f"Baseline error: target not found: {target}\n")
        return None, 2
    with tempfile.TemporaryDirectory(prefix="remmap-baseline-") as td:
        out = Path(td) / "scan.json"
        argv = ["scan", target, "-f", "json", "-o", str(out), "--fail-on", "none", "--skip-baseline"]
        if getattr(args, "rules", None):
            argv += ["--rules", args.rules]
        if getattr(args, "rules_file", None):
            argv += ["--rules-file", args.rules_file]
        if getattr(args, "config", None):
            argv += ["--config", args.config]
        if getattr(args, "no_config", False):
            argv.append("--no-config")
        for rid in getattr(args, "ignore_rule", None) or []:
            argv += ["--ignore-rule", rid]
        for pat in getattr(args, "exclude", None) or []:
            argv += ["--exclude", pat]
        captured_err = io.StringIO()
        captured_out = io.StringIO()
        with contextlib.redirect_stderr(captured_err), contextlib.redirect_stdout(captured_out):
            rc = main(argv)
        if not out.is_file():
            sys.stderr.write(captured_err.getvalue() or "Baseline error: scan produced no output.\n")
            return None, 2
        try:
            data = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"Baseline error: could not read scan output: {exc}\n")
            return None, 2
        if rc == 2:
            sys.stderr.write(captured_err.getvalue())
            return None, 2
    findings = [_finding_from_dict(d) for d in data.get("findings", []) if isinstance(d, dict)]
    return findings, 0


def _diff_payload(diff: BaselineDiff, baseline_path: str, target: str) -> dict[str, Any]:
    return {
        "baseline": baseline_path,
        "target": target,
        "summary": diff.summary(),
        "new": [
            {"rule_id": f.rule_id, "severity": f.severity.value, "target": f.target, "line": f.line, "title": f.title}
            for f in diff.new
        ],
        "unchanged": [
            {"rule_id": f.rule_id, "severity": f.severity.value, "target": f.target, "line": f.line, "title": f.title}
            for f in diff.unchanged
        ],
        "resolved": [
            {"rule_id": e.rule_id, "severity": e.severity, "target": e.target, "title": e.title, "count": n}
            for e, n in diff.resolved
        ],
    }


def _render_diff_text(diff: BaselineDiff, baseline_path: str, target: str) -> str:
    s = diff.summary()
    lines = [
        f"Baseline diff: {target} vs {baseline_path}",
        f"New: {s['new']} | Unchanged (baselined): {s['unchanged']} | Resolved: {s['resolved']}",
    ]
    if diff.new:
        lines.append("")
        lines.append("New findings:")
        for f in diff.new:
            lines.append(f"  + [{f.severity.value.upper()}] {f.rule_id} {f.target}:{f.line} - {f.title}")
    if diff.resolved:
        lines.append("")
        lines.append("Resolved findings:")
        for e, n in diff.resolved:
            suffix = f" (x{n})" if n > 1 else ""
            lines.append(f"  - [{(e.severity or 'unknown').upper()}] {e.rule_id} {e.target} - {e.title}{suffix}")
    if diff.unchanged and not diff.new and not diff.resolved:
        lines.append("No change since the baseline.")
    return "\n".join(lines) + "\n"


def run_baseline_command(args: Any) -> int:
    action = getattr(args, "baseline_action", None)
    if action not in ("create", "update", "diff"):
        sys.stderr.write("Usage: remmap baseline {create|update|diff} [target] [-o PATH]\n")
        return 2
    target = getattr(args, "target", ".") or "."
    baseline_path = getattr(args, "output", None) or DEFAULT_BASELINE_NAME
    root = _root_for(target)

    existing = None
    if action in ("update", "diff"):
        try:
            existing = load_baseline_file(baseline_path)
        except FileNotFoundError:
            if action == "diff":
                sys.stderr.write(f"Baseline error: baseline file not found: {baseline_path}\n")
                return 2
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"Baseline error: {exc}\n")
            return 2

    findings, rc = collect_scan_findings(args)
    if findings is None:
        return rc

    diff = diff_findings(findings, existing, root) if existing is not None else None

    if action in ("create", "update"):
        try:
            count = save_baseline(findings, baseline_path, root)
        except OSError as exc:
            sys.stderr.write(f"Baseline error: cannot write {baseline_path}: {exc}\n")
            return 2
        if action == "create" or diff is None:
            sys.stdout.write(f"Created baseline {baseline_path} with {count} finding(s).\n")
        else:
            s = diff.summary()
            sys.stdout.write(
                f"Updated baseline {baseline_path}: {count} finding(s) "
                f"({s['new']} new, {s['resolved']} resolved, {s['unchanged']} unchanged).\n"
            )
        return 0

    assert diff is not None
    if getattr(args, "format", "text") == "json":
        sys.stdout.write(json.dumps(_diff_payload(diff, baseline_path, target), indent=2) + "\n")
    else:
        sys.stdout.write(_render_diff_text(diff, baseline_path, target))
    if diff.new and getattr(args, "fail_on_new", False):
        return 1
    return 0


def run_rules_validate(args: Any) -> int:
    from remmap.yaml_rules import validate_rule_paths

    paths = list(getattr(args, "rules_paths", None) or [])
    if not paths:
        sys.stderr.write("Usage: remmap rules validate <file_or_dir> [...]\n")
        return 2
    from remmap.rulepacks import RulepackValidationError, find_pack_manifest, load_rulepack

    missing = [p for p in paths if not Path(p).exists()]
    expanded_paths: list[str] = []
    pack_errors: list[str] = []
    for p in paths:
        mp = find_pack_manifest(p) if Path(p).exists() else None
        if mp is not None:
            try:
                pack = load_rulepack(mp)
                expanded_paths.extend(str(f) for f in pack.rule_files)
            except RulepackValidationError as exc:
                pack_errors.extend(exc.diagnostics)
        else:
            expanded_paths.append(p)
    report = validate_rule_paths(expanded_paths) if expanded_paths else validate_rule_paths([])
    if pack_errors:
        report.errors.extend(pack_errors)
    as_json = getattr(args, "format", "text") == "json"
    total = len(report.rules) + report.toml_rules
    if as_json:
        sys.stdout.write(
            json.dumps(
                {
                    "ok": report.ok,
                    "files": report.files,
                    "rules": total,
                    "rule_ids": sorted([r.metadata.rule_id for r in report.rules]),
                    "errors": report.errors,
                },
                indent=2,
            )
            + "\n"
        )
    elif report.ok:
        sys.stdout.write(f"OK: {total} custom rule(s) valid in {len(report.files)} file(s).\n")
        for r in report.rules:
            sys.stdout.write(f"  - {r.metadata.rule_id} [{r.metadata.severity.value}] {r.metadata.title}\n")
    else:
        sys.stdout.write(f"INVALID: {len(report.errors)} problem(s) found.\n")
        for err in report.errors:
            sys.stdout.write(f"  - {err}\n")
    if missing:
        return 2
    return 0 if report.ok else 1
