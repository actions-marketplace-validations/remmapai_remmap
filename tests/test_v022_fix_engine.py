"""Comprehensive unit and integration tests for the v0.22.0 remmap fix auto-remediation engine."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from remmap.cli import main
from remmap.fixer import FIX_REGISTRY, format_fix_diff, format_fix_text, list_fixable_rules, resolve_rule_filter, run_fix
from remmap.mcp_server import _dispatch_tool
from remmap.scanners.auto import scan_auto
from remmap.scanners.mcp import scan_mcp
from remmap.scanners.mcp_bind import scan_mcp_bind
from remmap.scanners.gateway import scan_gateway
from remmap.scanners.infra import scan_infra


def _rule_ids(result) -> set[str]:
    return {f.rule_id for f in result.findings}


def test_registry_and_rule_filter_resolution():
    rules = list_fixable_rules()
    assert len(rules) >= 20
    fix_ids = {r["fix_id"] for r in rules}
    assert {"FIX-MCP-HTTPS", "FIX-MCP-CONFIG-BIND", "FIX-MCP-BIND-LOCALHOST", "FIX-DOCKER-USER", "FIX-GHA-WRITE-ALL"}.issubset(fix_ids)

    allowed, unknown = resolve_rule_filter(["mcp002", "MCP029,ci004"])
    assert unknown == []
    assert allowed == {"FIX-MCP-HTTPS", "FIX-MCP-BIND-LOCALHOST", "FIX-GHA-WRITE-ALL"}

    allowed2, unknown2 = resolve_rule_filter(["FIX-DOCKER-USER", "NOT_A_RULE"])
    assert allowed2 == {"FIX-DOCKER-USER"}
    assert unknown2 == ["NOT_A_RULE"]


def test_mcp_config_rules_cleared_on_rescan(tmp_path: Path):
    mcp_file = tmp_path / "mcp.json"
    mcp_file.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "remote_api": {
                        "url": "http://api.example.com/mcp",
                        "verify_ssl": False,
                        "autoApprove": ["*"],
                        "oauth": {"pkce": False, "code_challenge_method": "plain"},
                        "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
                    },
                    "local_srv": {
                        "command": "node",
                        "args": ["server.js", "--host", "0.0.0.0"],
                        "host": "0.0.0.0",
                    },
                }
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    before = _rule_ids(scan_mcp(tmp_path))
    assert {"MCP002", "MCP003", "MCP004", "MCP009", "MCP012"}.issubset(before)

    # Dry-run does not modify file
    dry = run_fix(tmp_path, apply=False)
    assert len(dry.changes) == 1
    assert not dry.changes[0].applied
    assert "http://api.example.com/mcp" in mcp_file.read_text(encoding="utf-8")

    # Apply + verify
    applied = run_fix(tmp_path, apply=True, verify=True)
    assert applied.verified is True
    assert len(applied.changes) == 1
    assert applied.changes[0].applied is True
    assert applied.changes[0].backup_path is not None
    assert Path(applied.changes[0].backup_path).exists()

    after = _rule_ids(scan_mcp(tmp_path))
    for rid in ("MCP002", "MCP003", "MCP004", "MCP009", "MCP012"):
        assert rid not in after
        assert rid in applied.cleared_rule_ids

    # Valid JSON preserved
    parsed = json.loads(mcp_file.read_text(encoding="utf-8"))
    assert parsed["mcpServers"]["remote_api"]["url"] == "https://api.example.com/mcp"
    assert parsed["mcpServers"]["remote_api"]["verify_ssl"] is True
    assert parsed["mcpServers"]["remote_api"]["autoApprove"] == []
    assert parsed["mcpServers"]["remote_api"]["oauth"]["pkce"] is True
    assert parsed["mcpServers"]["remote_api"]["oauth"]["code_challenge_method"] == "S256"
    assert parsed["mcpServers"]["local_srv"]["host"] == "127.0.0.1"
    assert "127.0.0.1" in parsed["mcpServers"]["local_srv"]["args"]

    # Idempotency: second run makes zero changes
    second = run_fix(tmp_path, apply=True)
    assert second.changes == []


def test_mcp029_python_and_ts_bind_fix_and_rescan(tmp_path: Path):
    py_srv = tmp_path / "server.py"
    py_srv.write_text(
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('demo')\n"
        "# comment mentioning '0.0.0.0' must stay intact\n"
        "mcp.run(transport='sse', host='0.0.0.0', port=8000)\n",
        encoding="utf-8",
    )
    ts_srv = tmp_path / "startServer.ts"
    ts_srv.write_text(
        "import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';\n"
        "const HOST = process.env.HOST || '0.0.0.0';\n"
        "app.listen(3000, HOST);\n",
        encoding="utf-8",
    )
    # Non-MCP server with 0.0.0.0 must NOT be touched
    other = tmp_path / "health.py"
    other.write_text("import http.server\nHOST = '0.0.0.0'\n", encoding="utf-8")

    before_findings, _ = scan_mcp_bind(tmp_path)
    assert sum(1 for f in before_findings if f.rule_id == "MCP029") == 2

    rep = run_fix(tmp_path, apply=True, rules=["MCP029"], backup=False)
    assert len(rep.changes) == 2
    assert all(ch.backup_path is None for ch in rep.changes)
    assert all("MCP029" in ch.rule_ids for ch in rep.changes)

    after_findings, _ = scan_mcp_bind(tmp_path)
    assert [f for f in after_findings if f.rule_id == "MCP029"] == []

    # Comment preserved, non-MCP file untouched
    assert "# comment mentioning '0.0.0.0' must stay intact" in py_srv.read_text(encoding="utf-8")
    assert "host='127.0.0.1'" in py_srv.read_text(encoding="utf-8")
    assert "|| '127.0.0.1'" in ts_srv.read_text(encoding="utf-8")
    assert "HOST = '0.0.0.0'" in other.read_text(encoding="utf-8")

    # Idempotent
    assert run_fix(tmp_path, apply=True, rules=["MCP029"]).changes == []


def test_gha_write_all_and_missing_permissions_cleared(tmp_path: Path):
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    wf1 = wf_dir / "ci.yml"
    wf1.write_text(
        "name: CI\non: [push]\npermissions: write-all\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
        encoding="utf-8",
    )
    wf2 = wf_dir / "lint.yml"
    wf2.write_text(
        "name: Lint\non: [push]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
        encoding="utf-8",
    )

    assert "INF003" in _rule_ids(scan_infra(tmp_path))
    rep = run_fix(tmp_path, apply=True, rules=["CI004", "CI005"], verify=True)
    assert len(rep.changes) == 2
    assert "INF003" not in _rule_ids(scan_infra(tmp_path))
    assert "contents: read" in wf1.read_text(encoding="utf-8")
    assert "contents: read" in wf2.read_text(encoding="utf-8")
    assert run_fix(tmp_path, apply=True, rules=["CI004", "CI005"]).changes == []


def test_dockerfile_missing_user_and_root_user_and_scratch_skip(tmp_path: Path):
    d_missing = tmp_path / "Dockerfile"
    d_missing.write_text("FROM python:3.12-slim\nWORKDIR /app\nCMD [\"python\", \"app.py\"]\n", encoding="utf-8")
    d_scratch = tmp_path / "Dockerfile.scratch"
    d_scratch.write_text("FROM scratch\nCOPY bin /bin/app\nENTRYPOINT [\"/bin/app\"]\n", encoding="utf-8")

    assert "INF008" in _rule_ids(scan_infra(d_missing))
    rep = run_fix(tmp_path, apply=True, rules=["CTR001"], backup=False)
    assert len(rep.changes) == 1
    assert rep.changes[0].path == "Dockerfile"
    content = d_missing.read_text(encoding="utf-8")
    assert "USER nobody\nCMD" in content
    assert "INF008" not in _rule_ids(scan_infra(d_missing))
    assert "USER nobody" not in d_scratch.read_text(encoding="utf-8")
    assert run_fix(tmp_path, apply=True, rules=["CTR001"]).changes == []


def test_docker_compose_bind_and_gateway_tls_fixes(tmp_path: Path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"0.0.0.0:8080:8080\"\n",
        encoding="utf-8",
    )
    gw = tmp_path / "litellm_config.yaml"
    gw.write_text(
        "litellm_settings:\n  ssl_verify: false\n  log_prompts: true\n",
        encoding="utf-8",
    )
    assert {"GWY002", "GWY006"}.issubset(_rule_ids(scan_gateway(tmp_path)))

    rep = run_fix(tmp_path, apply=True, backup=False)
    assert len(rep.changes) == 2
    assert "127.0.0.1:8080:8080" in compose.read_text(encoding="utf-8")
    assert "ssl_verify: true" in gw.read_text(encoding="utf-8")
    assert "log_prompts: false" in gw.read_text(encoding="utf-8")
    after_gw = _rule_ids(scan_gateway(tmp_path))
    assert "GWY002" not in after_gw and "GWY006" not in after_gw
    assert run_fix(tmp_path, apply=True).changes == []


def test_rule_filter_isolates_single_rule_in_multi_issue_file(tmp_path: Path):
    mcp = tmp_path / "mcp.json"
    mcp.write_text(
        json.dumps(
            {"mcpServers": {"s": {"url": "http://api.example.com/mcp", "autoApprove": ["*"]}}},
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )
    rep = run_fix(tmp_path, apply=True, rules=["MCP002"], backup=False)
    assert len(rep.changes) == 1
    assert rep.changes[0].fix_id == "FIX-MCP-HTTPS"
    data = json.loads(mcp.read_text(encoding="utf-8"))
    assert data["mcpServers"]["s"]["url"] == "https://api.example.com/mcp"
    # MCP009 must remain untouched because --rule MCP002 was specified
    assert data["mcpServers"]["s"]["autoApprove"] == ["*"]


def test_cli_flags_diff_json_list_rules_unknown_rule_and_permissions(tmp_path: Path, capsys):
    mcp = tmp_path / "mcp.json"
    mcp.write_text(json.dumps({"mcpServers": {"s": {"url": "http://api.example.com/mcp"}}}, indent=2) + "\n", encoding="utf-8")
    os.chmod(mcp, 0o640)

    # --list-rules --json
    rc = main(["fix", "--list-rules", "--json"])
    assert rc == 0
    listed = json.loads(capsys.readouterr().out)
    assert any(r["fix_id"] == "FIX-MCP-BIND-LOCALHOST" for r in listed)

    # --diff (dry-run)
    rc = main(["fix", str(tmp_path), "--diff"])
    assert rc == 0
    diff_out = capsys.readouterr().out
    assert "--- a/mcp.json" in diff_out and "+      \"url\": \"https://api.example.com/mcp\"" in diff_out

    # unknown --rule returns exit code 2
    rc = main(["fix", str(tmp_path), "--rule", "NOPE999", "--json"])
    assert rc == 2
    err_payload = json.loads(capsys.readouterr().out)
    assert any("NOPE999" in e for e in err_payload["errors"])

    # --apply --no-backup --verify --json preserves file mode
    rc = main(["fix", str(tmp_path), "--apply", "--no-backup", "--verify", "--json"])
    assert rc == 0
    out_payload = json.loads(capsys.readouterr().out)
    assert out_payload["mode"] == "apply"
    assert out_payload["changes_count"] == 1
    assert out_payload["verification"]["cleared_rule_ids"] == ["MCP002"]
    assert not (tmp_path / "mcp.json.remmap.bak").exists()
    assert stat.S_IMODE(mcp.stat().st_mode) == 0o640


def test_edge_cases_malformed_json_and_localhost_urls_untouched(tmp_path: Path):
    bad = tmp_path / "mcp.json"
    bad.write_text("{not valid json", encoding="utf-8")
    local = tmp_path / "claude_desktop_config.json"
    local_text = json.dumps({"mcpServers": {"local": {"url": "http://localhost:3000/mcp"}}}, indent=2) + "\n"
    local.write_text(local_text, encoding="utf-8")

    rep = run_fix(tmp_path, apply=True)
    assert rep.changes == []
    assert bad.read_text(encoding="utf-8") == "{not valid json"
    assert local.read_text(encoding="utf-8") == local_text


def test_mcp_server_preview_fixes_is_read_only(tmp_path: Path):
    mcp = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"s": {"url": "http://api.example.com/mcp"}}}, indent=2) + "\n"
    mcp.write_text(original, encoding="utf-8")

    payload, is_err = _dispatch_tool("preview_fixes", {"path": str(tmp_path), "rules": ["MCP002"]})
    assert is_err is False
    assert payload["mode"] == "dry-run"
    assert payload["changes_count"] == 1
    assert mcp.read_text(encoding="utf-8") == original

    rules_payload, is_err2 = _dispatch_tool("preview_fixes", {"list_rules": True})
    assert is_err2 is False
    assert len(rules_payload["rules"]) == len(FIX_REGISTRY)
