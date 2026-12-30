"""Tests for baseline diffing and custom YAML policy rules (v0.22.0)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from remmap.baseline import context_fingerprint, diff_findings, load_baseline_file
from remmap.cli import main
from remmap.models import Finding, Severity
from remmap.policy import finding_fingerprint, write_baseline
from remmap.models import ScanResult
from remmap.yaml_rules import parse_rules_document, validate_rule_paths

MCP_BAD = '{\n  "mcpServers": {\n    "remote": {"url": "http://example.com/mcp"}\n  }\n}\n'


def _project(tmp_path: Path) -> Path:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "mcp.json").write_text(MCP_BAD, encoding="utf-8")
    return proj


def _json_out(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


# ---------------------------------------------------------------------------
# Baseline
# ---------------------------------------------------------------------------


def test_baseline_create_writes_context_fingerprints(tmp_path: Path, capsys) -> None:
    proj = _project(tmp_path)
    out = tmp_path / ".remmap-baseline.json"
    rc = main(["baseline", "create", str(proj), "-o", str(out)])
    assert rc == 0
    assert "Created baseline" in capsys.readouterr().out
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["schema"] == "remmap-baseline-v1"
    assert data["fingerprint_version"] == 2
    assert data["count"] >= 1
    entry = next(e for e in data["entries"] if e["rule_id"] == "MCP002")
    assert len(entry["context_fingerprint"]) == 64
    assert entry["fingerprint"]
    assert entry["count"] == 1


def test_line_shift_keeps_finding_baselined(tmp_path: Path, capsys) -> None:
    proj = _project(tmp_path)
    out = tmp_path / "base.json"
    assert main(["baseline", "create", str(proj), "-o", str(out)]) == 0
    capsys.readouterr()
    (proj / "mcp.json").write_text("\n\n\n" + MCP_BAD.replace("\n", "\n\n"), encoding="utf-8")
    rc = main(["scan", str(proj), "--baseline", str(out), "--fail-on", "high", "-f", "json", "--no-config"])
    payload = _json_out(capsys)
    assert rc == 0
    assert payload["findings"] == []
    assert payload["baseline"]["baselined"] == 1
    assert payload["baseline"]["new"] == 0


def test_fingerprint_ignores_line_and_whitespace() -> None:
    a = Finding("MCP002", "mcp", "t", "m", Severity.HIGH, "./cfg/mcp.json", line=3, evidence="http://x.example/mcp")
    b = Finding("MCP002", "mcp", "t", "m", Severity.HIGH, "cfg/mcp.json", line=40, evidence="http://x.example/mcp  ")
    c = Finding("MCP002", "mcp", "t", "m", Severity.HIGH, "cfg/other.json", line=3, evidence="http://x.example/mcp")
    assert context_fingerprint(a) == context_fingerprint(b)
    assert context_fingerprint(a) != context_fingerprint(c)


def test_new_finding_fails_ci_and_is_reported(tmp_path: Path, capsys) -> None:
    proj = _project(tmp_path)
    out = tmp_path / "base.json"
    assert main(["baseline", "create", str(proj), "-o", str(out)]) == 0
    capsys.readouterr()
    (proj / "mcp.json").write_text(
        json.dumps({"mcpServers": {
            "remote": {"url": "http://example.com/mcp"},
            "newbad": {"url": "https://mcp.example.com/mcp", "inheritEnv": True},
        }}),
        encoding="utf-8",
    )
    rc = main(["scan", str(proj), "--baseline", str(out), "--fail-on", "high", "-f", "json", "--no-config"])
    payload = _json_out(capsys)
    assert rc == 1
    assert {f["rule_id"] for f in payload["findings"]} == {"MCP018"}
    assert payload["baseline"]["new"] == 1
    assert payload["baseline"]["suppressed"] == 1


def test_include_baselined_marks_but_does_not_gate(tmp_path: Path, capsys) -> None:
    proj = _project(tmp_path)
    out = tmp_path / "base.json"
    assert main(["baseline", "create", str(proj), "-o", str(out)]) == 0
    capsys.readouterr()
    rc = main(["scan", str(proj), "--baseline", str(out), "--include-baselined", "--fail-on", "high", "-f", "json", "--no-config"])
    payload = _json_out(capsys)
    assert rc == 0
    assert len(payload["findings"]) == 1
    assert payload["findings"][0]["metadata"]["baselined"] is True
    assert payload["baseline"]["included"] is True

    rc = main(["scan", str(proj), "--baseline", str(out), "--include-baselined", "--fail-on", "high", "-f", "sarif", "--no-config"])
    sarif = _json_out(capsys)
    assert rc == 0
    res = sarif["runs"][0]["results"][0]
    assert res["baselineState"] == "unchanged"
    assert res["suppressions"][0]["kind"] == "external"
    assert sarif["runs"][0]["properties"]["baseline"]["baselined"] == 1

    rc = main(["scan", str(proj), "--baseline", str(out), "--include-baselined", "--fail-on", "high", "-f", "ocsf", "--no-config"])
    lines = [json.loads(l) for l in capsys.readouterr().out.splitlines() if l.strip()]
    assert rc == 0
    assert lines[0]["unmapped"]["baselined"] is True


def test_text_output_reports_baseline_summary(tmp_path: Path, capsys) -> None:
    proj = _project(tmp_path)
    out = tmp_path / "base.json"
    assert main(["baseline", "create", str(proj), "-o", str(out)]) == 0
    capsys.readouterr()
    rc = main(["scan", str(proj), "--baseline", str(out), "--no-config"])
    text = capsys.readouterr().out
    assert rc == 0
    assert "Baseline: 1 baselined finding(s) suppressed, 0 new, 0 resolved" in text


def test_resolved_finding_reported_by_diff(tmp_path: Path, capsys) -> None:
    proj = _project(tmp_path)
    out = tmp_path / "base.json"
    assert main(["baseline", "create", str(proj), "-o", str(out)]) == 0
    capsys.readouterr()
    (proj / "mcp.json").write_text(MCP_BAD.replace("http://", "https://"), encoding="utf-8")
    rc = main(["baseline", "diff", str(proj), "-o", str(out), "-f", "json"])
    payload = _json_out(capsys)
    assert rc == 0
    assert payload["summary"]["resolved"] == 1
    assert payload["summary"]["new"] == 0
    assert payload["resolved"][0]["rule_id"] == "MCP002"

    rc = main(["scan", str(proj), "--baseline", str(out), "-f", "json", "--no-config"])
    scan = _json_out(capsys)
    assert rc == 0
    assert scan["baseline"]["resolved"] == 1


def test_baseline_update_rewrites_and_reports(tmp_path: Path, capsys) -> None:
    proj = _project(tmp_path)
    out = tmp_path / "base.json"
    assert main(["baseline", "create", str(proj), "-o", str(out)]) == 0
    capsys.readouterr()
    (proj / "mcp.json").write_text(MCP_BAD.replace("http://", "https://"), encoding="utf-8")
    rc = main(["baseline", "update", str(proj), "-o", str(out)])
    text = capsys.readouterr().out
    assert rc == 0
    assert "1 resolved" in text
    data = json.loads(out.read_text(encoding="utf-8"))
    assert all(e["rule_id"] != "MCP002" for e in data["entries"])


def test_diff_fail_on_new_exit_code(tmp_path: Path, capsys) -> None:
    proj = _project(tmp_path)
    out = tmp_path / "base.json"
    assert main(["baseline", "create", str(proj), "-o", str(out)]) == 0
    (proj / "extra.json").write_text(MCP_BAD.replace("remote", "second"), encoding="utf-8")
    capsys.readouterr()
    assert main(["baseline", "diff", str(proj), "-o", str(out), "--fail-on-new"]) == 1
    assert main(["baseline", "diff", str(proj), "-o", str(out)]) == 0
    assert main(["baseline", "diff", str(proj), "-o", str(tmp_path / "missing.json")]) == 2


def test_legacy_baseline_files_still_suppress(tmp_path: Path, capsys) -> None:
    proj = _project(tmp_path)
    rc = main(["scan", str(proj), "-f", "json", "--no-config"])
    payload = _json_out(capsys)
    f = next(x for x in payload["findings"] if x["rule_id"] == "MCP002")
    finding = Finding(f["rule_id"], f["scanner"], f["title"], f["message"], Severity(f["severity"]), f["target"], f["line"], f["evidence"])
    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps({
        "schema": "remmap-baseline-v1",
        "entries": [{"fingerprint": finding_fingerprint(finding), "rule_id": "MCP002"}],
    }), encoding="utf-8")
    loaded = load_baseline_file(legacy)
    assert loaded.legacy_only
    rc = main(["scan", str(proj), "--baseline", str(legacy), "--fail-on", "high", "-f", "json", "--no-config"])
    out = _json_out(capsys)
    assert rc == 0
    assert out["findings"] == []


def test_invalid_baseline_exits_2(tmp_path: Path, capsys) -> None:
    proj = _project(tmp_path)
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main(["scan", str(proj), "--baseline", str(bad), "--no-config"]) == 2
    assert "baseline" in capsys.readouterr().err.lower()


def test_duplicate_occurrences_counted(tmp_path: Path) -> None:
    mk = lambda line: Finding("ORG-1", "custom", "t", "m", Severity.HIGH, "a.txt", line, "needle")
    base_file = tmp_path / "b.json"
    from remmap.baseline import save_baseline

    save_baseline([mk(1)], base_file)
    diff = diff_findings([mk(5), mk(9)], load_baseline_file(base_file))
    assert len(diff.unchanged) == 1
    assert len(diff.new) == 1


# ---------------------------------------------------------------------------
# Custom YAML rules
# ---------------------------------------------------------------------------

RULES_YAML = """
version: 1
rules:
  - id: ORG-HTTP
    title: Plain HTTP URL
    severity: high
    category: transport
    message: Plain HTTP URL found.
    remediation: Use HTTPS.
    file_globs: ["*.conf"]
    exclude_globs: ["skip.conf"]
    regex: 'http://[a-z0-9.-]+'
    not_regex: 'localhost'
  - id: ORG-DEBUG
    title: Debug enabled
    severity: medium
    file_globs: ["*.json"]
    json_path:
      path: app.debug
      equals: true
  - id: ORG-PRIV
    title: Privileged container
    severity: high
    file_globs: ["*.yaml", "*.yml"]
    yaml_key:
      path: services.*.privileged
      equals: true
  - id: ORG-ALL
    title: Both markers present
    severity: low
    file_globs: ["*.txt"]
    contains_all: ["alpha", "beta"]
  - id: ORG-ANY
    title: Any marker present
    severity: low
    file_globs: ["*.md"]
    contains_any: ["gamma", "delta"]
    ignore_case: true
"""


def _rules_project(tmp_path: Path) -> tuple[Path, Path]:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "a.conf").write_text("url = http://service.example\nlocal = http://localhost\n", encoding="utf-8")
    (proj / "skip.conf").write_text("url = http://other.example\n", encoding="utf-8")
    (proj / "b.json").write_text('{"app": {"debug": true}}\n', encoding="utf-8")
    (proj / "compose.yaml").write_text("services:\n  web:\n    privileged: true\n", encoding="utf-8")
    (proj / "both.txt").write_text("alpha\nbeta\n", encoding="utf-8")
    (proj / "one.txt").write_text("alpha only\n", encoding="utf-8")
    (proj / "note.md").write_text("DELTA here\n", encoding="utf-8")
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "org.yaml").write_text(RULES_YAML, encoding="utf-8")
    return proj, rules


def _custom_findings(capsys) -> list[dict]:
    payload = _json_out(capsys)
    return [f for f in payload["findings"] if f["metadata"].get("custom_rule")]


def test_yaml_rules_single_file_matchers_and_exclusions(tmp_path: Path, capsys) -> None:
    proj, rules = _rules_project(tmp_path)
    rc = main(["scan", str(proj), "--rules", str(rules / "org.yaml"), "-f", "json", "--no-config"])
    assert rc == 0
    found = _custom_findings(capsys)
    ids = sorted((f["rule_id"], f["target"]) for f in found)
    assert ("ORG-HTTP", "a.conf") in ids
    assert ("ORG-HTTP", "skip.conf") not in ids
    assert ("ORG-DEBUG", "b.json") in ids
    assert ("ORG-PRIV", "compose.yaml") in ids
    assert ("ORG-ALL", "both.txt") in ids
    assert ("ORG-ALL", "one.txt") not in ids
    assert ("ORG-ANY", "note.md") in ids
    http = [f for f in found if f["rule_id"] == "ORG-HTTP"]
    assert len(http) == 1 and http[0]["line"] == 1
    assert http[0]["severity"] == "high"
    assert http[0]["message"] == "Plain HTTP URL found."


def test_yaml_rules_directory_and_custom_rule_gates_fail_on(tmp_path: Path, capsys) -> None:
    proj, rules = _rules_project(tmp_path)
    (rules / "more.yml").write_text(
        "rules:\n  - id: ORG-BETA\n    title: beta\n    severity: critical\n    file_globs: ['*.txt']\n    regex: 'beta'\n",
        encoding="utf-8",
    )
    rc = main(["scan", str(proj), "--rules", str(rules), "-f", "json", "--no-config", "--fail-on", "critical"])
    found = _custom_findings(capsys)
    assert rc == 1
    assert any(f["rule_id"] == "ORG-BETA" for f in found)
    assert any(f["rule_id"] == "ORG-HTTP" for f in found)


def test_rules_validate_ok_and_errors(tmp_path: Path, capsys) -> None:
    _, rules = _rules_project(tmp_path)
    assert main(["rules", "validate", str(rules)]) == 0
    assert "OK: 5 custom rule(s)" in capsys.readouterr().out

    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "rules:\n"
        "  - id: ORG-1\n    title: a\n    severity: severe\n    regex: '('\n    colour: red\n"
        "  - id: ORG-1\n    title: dup\n    regex: '(a+)+$'\n"
        "  - id: ORG-2\n    title: none\n",
        encoding="utf-8",
    )
    rc = main(["rules", "validate", str(bad), "-f", "json"])
    payload = _json_out(capsys)
    assert rc == 1
    joined = "\n".join(payload["errors"])
    assert "unknown field(s): colour" in joined
    assert "invalid severity" in joined
    assert "invalid regex" in joined
    assert "duplicate rule id" in joined
    assert "unsafe regex" in joined
    assert "at least one matcher" in joined
    assert main(["rules", "validate", str(tmp_path / "nope.yaml")]) == 2


def test_duplicate_ids_across_directory_files(tmp_path: Path) -> None:
    d = tmp_path / "r"
    d.mkdir()
    (d / "a.yaml").write_text("rules:\n  - id: ORG-X\n    title: a\n    regex: 'x'\n", encoding="utf-8")
    (d / "b.yaml").write_text("rules:\n  - id: ORG-X\n    title: b\n    regex: 'y'\n", encoding="utf-8")
    report = validate_rule_paths([d])
    assert not report.ok
    assert any("duplicate rule id 'ORG-X'" in e for e in report.errors)


def test_invalid_rules_make_scan_exit_2(tmp_path: Path, capsys) -> None:
    proj, _ = _rules_project(tmp_path)
    bad = tmp_path / "bad.yaml"
    bad.write_text("rules:\n  - id: ORG-1\n    title: a\n    regex: '(a+)+'\n", encoding="utf-8")
    rc = main(["scan", str(proj), "--rules", str(bad), "--no-config"])
    assert rc == 2
    assert "Custom rules error" in capsys.readouterr().err
    assert main(["scan", str(proj), "--rules", str(tmp_path / "missing"), "--no-config"]) == 2


def test_rules_listing_still_works(capsys) -> None:
    assert main(["rules", "--scanner", "mcp"]) == 0
    assert "MCP002" in capsys.readouterr().out


def test_parse_rules_document_rejects_bad_yaml() -> None:
    rules, errors = parse_rules_document("rules: [\n", "x.yaml")
    assert rules == [] and errors


def test_shipped_example_rules_validate() -> None:
    examples = Path(__file__).resolve().parents[1] / "examples" / "rules"
    report = validate_rule_paths([examples])
    assert report.ok, report.errors
    assert len(report.rules) >= 3


def test_custom_yaml_findings_work_with_baseline(tmp_path: Path, capsys) -> None:
    proj, rules = _rules_project(tmp_path)
    out = tmp_path / "base.json"
    assert main(["baseline", "create", str(proj), "-o", str(out), "--rules", str(rules), "--no-config"]) == 0
    capsys.readouterr()
    rc = main(["scan", str(proj), "--rules", str(rules), "--baseline", str(out), "--fail-on", "low", "-f", "json", "--no-config"])
    payload = _json_out(capsys)
    assert rc == 0
    assert payload["findings"] == []
    assert payload["baseline"]["baselined"] >= 5
