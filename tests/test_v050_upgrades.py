"""Tests for RemMap v0.5.0 upgrades."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
import yaml

from remmap.cli import main
from remmap.formatters import format_result
from remmap.git_diff import validate_git_ref
from remmap.mcp_server import handle_jsonrpc_message
from remmap.models import Finding, ScanResult, Severity
from remmap.policy import apply_policy, load_policy, parse_inline_ignore_rules


def _sample_result() -> ScanResult:
    return ScanResult(
        subcommand="scan",
        target=".",
        scanners_run=["mcp"],
        files_scanned=1,
        findings=[
            Finding(
                rule_id="MCP001",
                scanner="mcp",
                title="Hardcoded secret in MCP configuration",
                message="Literal API key detected in MCP env block.",
                severity=Severity.CRITICAL,
                target="mcp.json",
                line=5,
                evidence="OPENAI_API_KEY=sk-...",
                remediation="Move secrets to environment variables or a secret manager.",
                cwe=("CWE-798",),
                owasp_mcp=("MCP01",),
            ),
            Finding(
                rule_id="INF001",
                scanner="infra",
                title="Unpinned GitHub Action",
                message="Action uses mutable tag.",
                severity=Severity.MEDIUM,
                target=".github/workflows/ci.yml",
                line=12,
                evidence="uses: actions/checkout@v4",
                remediation="Pin actions to full 40-char commit SHA.",
            ),
        ],
    )


def test_explain_subcommand_text_json_markdown(capsys) -> None:
    rc = main(["explain", "mcp001"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "MCP001" in out
    assert "Remediation:" in out
    assert "remmap-ignore: MCP001" in out

    rc = main(["explain", "MCP001", "-f", "json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["rule_id"] == "MCP001"
    assert "remediation" in payload
    assert "MCP001" in payload["suppression"]["inline"]

    rc = main(["explain", "MCP001", "-f", "markdown"])
    assert rc == 0
    md = capsys.readouterr().out
    assert md.startswith("# MCP001:")
    assert "## Remediation" in md


def test_explain_unknown_rule_returns_2(capsys) -> None:
    rc = main(["explain", "MCP999"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "Unknown rule ID" in err
    assert "MCP001" in err


def test_rules_search_filter(capsys) -> None:
    rc = main(["rules", "--search", "MCP01", "-f", "json"])
    assert rc == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) >= 1
    assert any("MCP01" in r["owasp_mcp"] or "MCP01" in r["rule_id"] for r in rows)


def test_parse_inline_ignore_comments() -> None:
    assert parse_inline_ignore_rules("foo: bar  # remmap-ignore: INF001 -- accepted in CI") == {"INF001"}
    assert parse_inline_ignore_rules("// remmap-ignore: MCP001, MCP002 | reviewed") == {"MCP001", "MCP002"}
    assert parse_inline_ignore_rules("<!-- remmap-ignore: * -- test fixture -->") == {"*"}
    assert parse_inline_ignore_rules("normal comment without directive") == set()


def test_inline_suppression_same_line_and_above_and_override(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    wf = wf_dir / "ci.yml"
    wf.write_text(
        "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      # remmap-ignore: INF001 -- pinned by org policy\n"
        "      - uses: actions/checkout@v4\n",
        encoding="utf-8",
    )
    f = Finding(
        rule_id="INF001",
        scanner="infra",
        title="Unpinned Action",
        message="Unpinned action",
        severity=Severity.MEDIUM,
        target=".github/workflows/ci.yml",
        line=8,
    )
    res_sup = ScanResult(subcommand="scan", target=str(tmp_path), findings=[f])
    policy = load_policy(str(tmp_path))
    apply_policy(res_sup, policy, target_root=tmp_path)
    assert len(res_sup.findings) == 0
    assert res_sup.suppressed == 1

    res_raw = ScanResult(subcommand="scan", target=str(tmp_path), findings=[f])
    policy_no_inline = load_policy(str(tmp_path), inline_ignore=False)
    apply_policy(res_raw, policy_no_inline, target_root=tmp_path)
    assert len(res_raw.findings) == 1
    assert res_raw.suppressed == 0


def test_gitlab_and_ecs_formatters() -> None:
    res = _sample_result()
    gl = json.loads(format_result(res, "gitlab"))
    assert isinstance(gl, list) and len(gl) == 2
    assert gl[0]["check_name"] == "MCP001"
    assert gl[0]["severity"] == "blocker"
    assert gl[0]["location"]["path"] == "mcp.json"
    assert gl[0]["location"]["lines"]["begin"] == 5

    ecs_raw = format_result(res, "ecs")
    ecs_lines = [json.loads(line) for line in ecs_raw.strip().splitlines()]
    assert len(ecs_lines) == 2
    assert ecs_lines[0]["ecs"]["version"] == "8.11.0"
    assert ecs_lines[0]["rule"]["id"] == "MCP001"
    assert ecs_lines[0]["remmap"]["scanner"] == "mcp"
    assert ecs_lines[0]["file"]["path"] == "mcp.json"


def test_validate_git_ref_rejects_option_injection() -> None:
    assert validate_git_ref("main") == "main"
    assert validate_git_ref("origin/main") == "origin/main"
    assert validate_git_ref("HEAD~1") == "HEAD~1"
    with pytest.raises(ValueError):
        validate_git_ref("--exec=evil")
    with pytest.raises(ValueError):
        validate_git_ref("main; rm -rf /")


def test_cli_diff_and_staged_scanning(tmp_path: Path, capsys) -> None:
    def _git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    _git("init")
    _git("config", "user.email", "contact@remmap.com")
    _git("config", "user.name", "RemMap")

    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "old.yml").write_text(
        "name: old\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
        encoding="utf-8",
    )
    _git("add", ".")
    _git("commit", "-m", "initial")

    (tmp_path / "Dockerfile").write_text("FROM python:latest\nUSER root\n", encoding="utf-8")
    _git("add", "Dockerfile")

    rc = main(["scan", str(tmp_path), "--staged", "-f", "json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    targets = {f["target"] for f in data["findings"]}
    assert any("Dockerfile" in t for t in targets)
    assert not any("old.yml" in t for t in targets)

    resp = handle_jsonrpc_message({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {"name": "scan_diff", "arguments": {"path": str(tmp_path), "staged": True, "min_severity": "low"}},
    })
    assert resp is not None
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert "Dockerfile" in payload["changed_files"]
    assert payload["summary"]["total"] >= 1


def test_mcp_explain_rule_tool() -> None:
    resp = handle_jsonrpc_message({
        "jsonrpc": "2.0",
        "id": 100,
        "method": "tools/call",
        "params": {"name": "explain_rule", "arguments": {"rule_id": "MCP001"}},
    })
    assert resp is not None
    assert not resp["result"]["isError"]
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["rule_id"] == "MCP001"
    assert "remediation" in payload
    assert "remmap-ignore: MCP001" in payload["inline_ignore"]


def test_watch_ecs_jsonl_output(tmp_path: Path, capsys) -> None:
    cfg_path = tmp_path / "watch.toml"
    ocsf_path = tmp_path / "watch-ocsf.jsonl"
    ecs_path = tmp_path / "watch-ecs.jsonl"
    rc = main([
        "watch", "config",
        "--config", str(cfg_path),
        "--home", str(tmp_path),
        "--ocsf-path", str(ocsf_path),
        "--ecs-path", str(ecs_path),
        "-f", "json",
    ])
    assert rc == 0
    cfg_out = json.loads(capsys.readouterr().out)
    assert cfg_out["output"]["ecs_jsonl_path"] == str(ecs_path)

    rc = main([
        "watch", "--once",
        "--config", str(cfg_path),
        "--home", str(tmp_path),
        "--target", str(tmp_path),
        "--no-user-harnesses",
        "--offline",
        "-f", "json",
    ])
    assert rc == 0
    snap = json.loads(capsys.readouterr().out)
    assert snap["ecs_jsonl_path"] == str(ecs_path)
    assert snap["capabilities"]["remote_forwarding"] is False
    assert snap["capabilities"]["not_edr"] is True
    assert ecs_path.exists()
    if snap["ecs_events_written"] > 0:
        first = json.loads(ecs_path.read_text(encoding="utf-8").splitlines()[0])
        assert first["ecs"]["version"] == "8.11.0"
        assert first["event"]["module"] == "remmap.watch"


def test_action_yml_has_v050_inputs_and_outputs() -> None:
    data = yaml.safe_load(Path("action.yml").read_text(encoding="utf-8"))
    for key in ("diff-base", "staged", "no-inline-ignore"):
        assert key in data["inputs"]
    for key in ("findings-count", "critical-count", "high-count"):
        assert key in data["outputs"]
