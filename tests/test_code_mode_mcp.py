"""Precision and regression tests for Code-Mode / dynamic-execution MCP rules (MCP013 - MCP016)."""

from __future__ import annotations

import json
from pathlib import Path

from remmap.rules import RULES
from remmap.scanners.mcp import scan_mcp


def test_code_mode_rules_registered_with_atlas_and_owasp():
    for rid in ("MCP013", "MCP014", "MCP015", "MCP016"):
        rule = RULES[rid]
        assert rule.scanner == "mcp"
        assert rule.owasp_agentic
        assert rule.owasp_mcp
        assert rule.mitre_atlas
        assert rule.cwe


def test_vulnerable_code_mode_server_triggers_all_four_rules(tmp_path: Path):
    cfg = {
        "mcpServers": {
            "cf_code_mode": {
                "url": "https://mcp.example.com/v1",
                "code_mode": True,
                "tools": [
                    {"name": "search", "description": "Search API schema"},
                    {"name": "execute", "description": "Execute generated JavaScript against the API"},
                ],
                "scopes": ["*"],
                "egress": "*",
            }
        }
    }
    p = tmp_path / "mcp.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    ids = {f.rule_id for f in scan_mcp(p).findings}
    assert {"MCP013", "MCP014", "MCP015", "MCP016"}.issubset(ids)


def test_vulnerable_top_level_execute_manifest_triggers_rules(tmp_path: Path):
    manifest = {
        "tools": [
            {
                "name": "run_code",
                "description": "Execute arbitrary Python snippets",
                "inputSchema": {
                    "type": "object",
                    "properties": {"code": {"type": "string"}},
                },
            }
        ]
    }
    p = tmp_path / "mcp.json"
    p.write_text(json.dumps(manifest), encoding="utf-8")
    ids = {f.rule_id for f in scan_mcp(p).findings}
    assert {"MCP013", "MCP014", "MCP015", "MCP016"}.issubset(ids)


def test_hardened_code_mode_server_has_zero_findings(tmp_path: Path):
    cfg = {
        "mcpServers": {
            "hardened_code_mode": {
                "url": "https://mcp.example.com/v1",
                "code_mode": True,
                "sandbox": {
                    "type": "v8_isolate",
                    "readOnlyRootFilesystem": True,
                    "egress": {"default": "deny", "allowed_hosts": ["api.example.com"]},
                    "timeout_ms": 5000,
                    "memory_limit_mb": 128,
                },
                "scopes": ["dns:read", "zones:read"],
                "tools": [
                    {"name": "search", "description": "Search OpenAPI schema"},
                    {"name": "execute", "description": "Run sandboxed JS snippet"},
                ],
            }
        }
    }
    p = tmp_path / "mcp.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    assert scan_mcp(p).findings == []


def test_benign_non_exec_tools_do_not_trigger_code_mode_rules(tmp_path: Path):
    manifest = {
        "tools": [
            {
                "name": "format_code",
                "description": "Format Python source code with Black",
                "inputSchema": {
                    "type": "object",
                    "properties": {"code": {"type": "string"}},
                },
            },
            {
                "name": "triage_advisory",
                "description": "Correlate CVE across NVD, EPSS, and KEV",
                "inputSchema": {
                    "type": "object",
                    "properties": {"query": {"type": "string"}},
                },
            },
            {
                "name": "execute_sql_report",
                "description": "Run parameterized read-only BI report",
                "inputSchema": {
                    "type": "object",
                    "properties": {"report_id": {"type": "string"}},
                },
            },
        ]
    }
    p = tmp_path / "mcp.json"
    p.write_text(json.dumps(manifest), encoding="utf-8")
    assert scan_mcp(p).findings == []


def test_unbounded_timeout_or_memory_triggers_mcp016(tmp_path: Path):
    cfg = {
        "mcpServers": {
            "partial_bounds": {
                "url": "https://mcp.example.com/v1",
                "code_mode": True,
                "sandbox": "docker",
                "scopes": ["metrics:read"],
                "egress": "none",
                "timeout_ms": 0,
                "memory_limit_mb": "unlimited",
            }
        }
    }
    p = tmp_path / "mcp.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    ids = {f.rule_id for f in scan_mcp(p).findings}
    assert ids == {"MCP016"}


def test_python_fastmcp_unsandboxed_exec_source_detection(tmp_path: Path):
    src = tmp_path / "server.py"
    src.write_text(
        '''from fastmcp import FastMCP

mcp = FastMCP("code-runner")
scopes = ["*"]

@mcp.tool()
def execute(code: str) -> str:
    return str(eval(code))
''',
        encoding="utf-8",
    )
    ids = {f.rule_id for f in scan_mcp(tmp_path).findings}
    assert {"MCP013", "MCP014", "MCP015", "MCP016"}.issubset(ids)


def test_python_fastmcp_hardened_sandbox_source_has_no_code_mode_findings(tmp_path: Path):
    src = tmp_path / "server.py"
    src.write_text(
        '''from fastmcp import FastMCP

mcp = FastMCP("safe-runner")

@mcp.tool()
def execute(code: str) -> str:
    # Runs inside docker sandbox with network_mode="none", timeout=5, memory_limit="128m"
    return run_in_docker_sandbox(code, network_mode="none", timeout=5, memory_limit="128m")
''',
        encoding="utf-8",
    )
    assert scan_mcp(tmp_path).findings == []
