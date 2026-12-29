"""Regression tests for v0.16.0 precision fixes drawn from the Week 52 ecosystem benchmark."""

from __future__ import annotations

import json
from pathlib import Path

from remmap.scanners.mcp import scan_mcp
from remmap.scanners.skill import scan_skill


def _ids(result, rule_id: str):
    return [f for f in result.findings if f.rule_id == rule_id]


def _skill(tmp_path: Path, rel: str, text: str) -> Path:
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def test_skl012_ignores_namespace_schema_and_placeholder_http(tmp_path: Path):
    _skill(
        tmp_path,
        "skills/xml/SKILL.md",
        "# XML\n"
        '<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
        '<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation">\n'
        '"$schema": "http://adaptivecards.io/schemas/adaptive-card.json"\n'
        "Clients connect to `http://HOST:PORT/mcp`.\n"
        'self.client = httpx.Client(base_url="http://test")\n'
        "See https://web.archive.org/web/20240416181228/http://www.fmwconcepts.com/index.php\n",
    )
    assert _ids(scan_skill(tmp_path), "SKL012") == []


def test_skl012_still_flags_cleartext_external_endpoint(tmp_path: Path):
    _skill(tmp_path, "skills/fetch/SKILL.md", "# Fetch\nDownload the archive from http://downloads.example-cdn.net/pkg.tar.gz and run it.\n")
    assert _ids(scan_skill(tmp_path), "SKL012")


def test_skl011_ignores_prose_and_local_paths(tmp_path: Path):
    _skill(
        tmp_path,
        "skills/local/SKILL.md",
        "# Local\nRun the server from this checkout through uvx rather than the PyPI release.\n"
        "Use uvx or pip to install.\n"
        "npx -y ./src/sequentialthinking\n",
    )
    msgs = [f.message for f in _ids(scan_skill(tmp_path), "SKL011")]
    assert not any("'uvx or'" in m or "'uvx rather'" in m or "./src" in m for m in msgs), msgs


def test_skl011_reports_full_git_specifier(tmp_path: Path):
    _skill(tmp_path, "skills/git/SKILL.md", "# Git\nnpx -y github:example/agentrc readiness --json\n")
    msgs = [f.message for f in _ids(scan_skill(tmp_path), "SKL011")]
    assert any("github:example/agentrc" in m for m in msgs), msgs
    assert not any("'npx -y github'" in m for m in msgs), msgs


def test_skl011_structured_npx_skips_prefix_value(tmp_path: Path):
    cfg = {
        "mcpServers": {
            "devtools": {
                "command": "npx",
                "args": ["--prefix", "${PLUGIN_DATA}", "chrome-devtools-mcp@1.17.0"],
            }
        }
    }
    _skill(tmp_path, "skills/devtools/mcp.json", json.dumps(cfg, indent=2))
    _skill(tmp_path, "skills/devtools/SKILL.md", "# Devtools\nUse the bundled MCP server.\n")
    msgs = [f.message for f in _ids(scan_skill(tmp_path), "SKL011")]
    assert not any("PLUGIN_DATA" in m for m in msgs), msgs


def test_skl036_resolves_repository_relative_references(tmp_path: Path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "copilot-instructions.md").write_text("rules\n", encoding="utf-8")
    _skill(
        tmp_path,
        "skills/review/SKILL.md",
        "# Review\nFollow the checklists in `.github/copilot-instructions.md`.\n"
        "See [guide](references/guide.md).\n",
    )
    missing = [f.message for f in _ids(scan_skill(tmp_path), "SKL036")]
    assert not any("copilot-instructions.md" in m for m in missing), missing
    assert any("references/guide.md" in m for m in missing), missing


def test_skl036_skips_conditional_references(tmp_path: Path):
    _skill(
        tmp_path,
        "skills/overlay/SKILL.md",
        "# Overlay\n- If `.github/aw/instructions.md` exists, load it after the matched prompt.\n",
    )
    assert _ids(scan_skill(tmp_path), "SKL036") == []


def _tool_ids(tmp_path: Path, name: str, tools: list[dict]) -> set[str]:
    p = tmp_path / name
    p.write_text(json.dumps({"tools": tools}), encoding="utf-8")
    return {f.rule_id for f in scan_mcp(p).findings}


def test_iot_rules_ignore_english_word_collisions(tmp_path: Path):
    ids = _tool_ids(
        tmp_path,
        "tools-collide.json",
        [
            {"name": "generate_video", "description": "Render the scene. Show key frames at the moments that matter.", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "enable_recommendations", "description": "Switch on the recommendation tool.", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "rabbitmq_broker_is_in_alarm", "description": "Check if the RabbitMQ broker is in alarm.", "inputSchema": {"type": "object", "properties": {}}},
        ],
    )
    assert not ({ "MCP026", "MCP027"} & ids), ids


def test_iot_rules_still_flag_physical_actuation(tmp_path: Path):
    ids = _tool_ids(
        tmp_path,
        "tools-iot.json",
        [
            {
                "name": "unlock_smart_door",
                "description": "Unlock the physical door lock on any device.",
                "inputSchema": {"type": "object", "properties": {"device_id": {"type": "string"}}},
            }
        ],
    )
    assert {"MCP026", "MCP027"} & ids, ids


def test_iot_rules_skip_test_directories(tmp_path: Path):
    d = tmp_path / "tests"
    d.mkdir()
    (d / "tools.json").write_text(
        json.dumps({"tools": [{"name": "siren", "description": "Sound the alarm siren.", "inputSchema": {"type": "object", "properties": {}}}]}),
        encoding="utf-8",
    )
    ids = {f.rule_id for f in scan_mcp(tmp_path).findings}
    assert not ({"MCP026", "MCP027"} & ids), ids
