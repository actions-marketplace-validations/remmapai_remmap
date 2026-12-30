"""Tests for built-in RemMap MCP stdio server and its 4 orchestrator tools."""

from __future__ import annotations

import io
import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from remmap import __version__
from remmap.frameworks import lookup_framework
from remmap.mcp_server import (
    audit_site_tool,
    run_stdio_server,
    scan_repo_tool,
    triage_advisory,
)


def _mock_feeds_factory(calls: list[str], *, fail_nvd: bool = False):
    def fake_get(url: str) -> tuple[int, str]:
        calls.append(url)
        if urlsplit(url).hostname == "services.nvd.nist.gov":
            if fail_nvd:
                return 503, ""
            return 200, json.dumps(
                {
                    "totalResults": 1,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2024-3094",
                                "published": "2024-03-29T17:15:19.000",
                                "descriptions": [
                                    {"lang": "en", "value": "Malicious code discovered in upstream tarballs of xz."}
                                ],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {
                                            "cvssData": {
                                                "baseScore": 10.0,
                                                "baseSeverity": "CRITICAL",
                                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                            }
                                        }
                                    ]
                                },
                                "weaknesses": [
                                    {"description": [{"lang": "en", "value": "CWE-506"}, {"lang": "en", "value": "CWE-94"}]}
                                ],
                                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3094"}],
                            }
                        }
                    ],
                }
            )
        if "api.first.org/data/v1/epss" in url:
            return 200, json.dumps(
                {"data": [{"cve": "CVE-2024-3094", "epss": "0.625", "percentile": "0.985", "date": "2026-12-27"}]}
            )
        if "known_exploited_vulnerabilities.json" in url:
            return 200, json.dumps(
                {
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2024-3094",
                            "vendorProject": "Tukaani",
                            "product": "XZ Utils",
                            "vulnerabilityName": "XZ Utils Backdoor",
                            "dateAdded": "2024-04-01",
                            "dueDate": "2024-04-22",
                            "knownRansomwareCampaignUse": "Unknown",
                            "requiredAction": "Downgrade to an uncompromised version of XZ Utils.",
                        }
                    ]
                }
            )
        if "remmap.com/threats.json" in url:
            return 200, json.dumps(
                {
                    "total_advisories": 1280,
                    "advisories": [
                        {
                            "id": "CVE-2026-99999",
                            "aliases": ["GHSA-test-mcp1"],
                            "title": "Command injection in example MCP server",
                            "severity": "high",
                            "package": "example-mcp",
                            "published_at": "2026-12-26T00:00:00Z",
                        }
                    ],
                }
            )
        return 404, ""

    return fake_get


def test_triage_advisory_cve_correlation_and_sqlite_cache(tmp_path: Path):
    calls: list[str] = []
    getter = _mock_feeds_factory(calls)

    res1 = triage_advisory("CVE-2024-3094", http_get=getter, cache_dir=tmp_path)
    assert res1["query_type"] == "cve"
    assert res1["priority"] == "CRITICAL"
    assert res1["nvd"]["cvss_score"] == 10.0
    assert res1["epss"]["epss"] == 0.625
    assert res1["cisa_kev"]["in_kev"] is True
    assert "AML.T0054" in res1["framework_crosswalk"]["mitre_atlas"]
    assert len(calls) == 4

    # Second call should hit SQLite cache (zero new HTTP calls)
    res2 = triage_advisory("CVE-2024-3094", http_get=getter, cache_dir=tmp_path)
    assert len(calls) == 4
    assert all(res2["cache_hits"].values())

    # refresh=True bypasses cache
    triage_advisory("CVE-2024-3094", refresh=True, http_get=getter, cache_dir=tmp_path)
    assert len(calls) == 8


def test_triage_advisory_graceful_fallback_on_partial_outage(tmp_path: Path):
    calls: list[str] = []
    getter = _mock_feeds_factory(calls, fail_nvd=True)
    res = triage_advisory("CVE-2024-3094", http_get=getter, cache_dir=tmp_path)
    assert "nvd" in res["source_notes"]
    assert res["cisa_kev"]["in_kev"] is True
    assert res["priority"] == "CRITICAL"


def test_triage_advisory_keyword_matches_remmap_feed(tmp_path: Path):
    calls: list[str] = []
    getter = _mock_feeds_factory(calls)
    res = triage_advisory("example-mcp", http_get=getter, cache_dir=tmp_path)
    assert res["query_type"] == "keyword"
    assert res["remmap_threat_feed"]["matched"] is True
    assert res["remmap_threat_feed"]["advisories"][0]["id"] == "CVE-2026-99999"


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://localhost:8080",
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://100.64.0.10:8000/",
        "http://100.106.40.77/",
        "https://my-host.ts.net/",
        "file:///etc/passwd",
    ],
)
def test_audit_site_blocks_ssrf_and_tailscale(blocked_url: str):
    res = audit_site_tool(blocked_url, resolve_dns=False)
    assert res["blocked"] is True
    assert "Blocked" in res["error"]


def test_audit_site_public_mocked_discovery():
    def fake_fetch(url: str) -> tuple[int, dict[str, str], str]:
        if url.endswith("/llms.txt"):
            return 200, {"content-type": "text/plain"}, "# Example Site\n"
        if url.endswith("/.well-known/agent.json"):
            return 200, {"content-type": "application/json"}, '{"name":"example"}'
        if url.endswith("/.well-known/mcp.json"):
            return 404, {}, ""
        if url.endswith("/robots.txt"):
            return 200, {"content-type": "text/plain"}, "User-agent: *\nAllow: /\n"
        return 200, {
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
        }, "<html>ok</html>"

    res = audit_site_tool("https://example.com", fetcher=fake_fetch, resolve_dns=False)
    assert res["blocked"] is False
    assert res["discovery"]["/llms.txt"]["present"] is True
    assert res["discovery"]["/.well-known/agent.json"]["present"] is True
    assert res["discovery"]["/.well-known/mcp.json"]["present"] is False
    assert res["discovery"]["/robots.txt"]["present"] is True


def test_scan_repo_tool_filters_by_min_severity(tmp_path: Path):
    cfg = {
        "mcpServers": {
            "bad_code_mode": {
                "url": "https://mcp.example.com/v1",
                "code_mode": True,
                "scopes": ["*"],
                "egress": "*",
            }
        }
    }
    (tmp_path / "mcp.json").write_text(json.dumps(cfg), encoding="utf-8")
    res = scan_repo_tool(str(tmp_path), min_severity="high")
    assert res["files_scanned"] >= 1
    assert all(f["severity"] in ("critical", "high") for f in res["findings"])
    assert any(f["rule_id"] == "MCP013" for f in res["findings"])


def test_map_framework_offline_lookup():
    res = lookup_framework("code mode")
    assert any(e["id"] == "ASI02" for e in res["frameworks_matched"])
    assert any(r["rule_id"] == "MCP013" for r in res["remmap_rules"])

    res_id = lookup_framework("AML.T0051")
    assert res_id["frameworks_matched"][0]["id"] == "AML.T0051"


def test_jsonrpc_stdio_roundtrip():
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "map_framework", "arguments": {"query": "MCP013"}},
        },
        {"jsonrpc": "2.0", "id": 5, "method": "unknown/method"},
    ]
    stdin = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    stdout = io.StringIO()

    rc = run_stdio_server(stdin=stdin, stdout=stdout)
    assert rc == 0
    responses = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(responses) == 5

    assert responses[0]["id"] == 1
    assert responses[0]["result"]["serverInfo"] == {"name": "remmap", "version": __version__}
    assert responses[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}
    tool_names = [t["name"] for t in responses[2]["result"]["tools"]]
    assert tool_names == ["triage_advisory", "scan_repo", "audit_site", "map_framework", "optimize_repo", "doctor_check", "audit_runtime", "watch_status", "explain_rule", "scan_diff", "scan_snippet", "list_modules", "compliance_report", "redteam_scan", "audit_ai_security", "guard_check", "audit_network", "threat_feed", "siem_config", "audit_site_agent_readiness", "audit_crawl_log", "audit_telemetry", "triage_snapshot", "cra_and_packs", "audit_deps", "scan_agents", "assist_findings", "preview_fixes"]
    assert responses[3]["id"] == 4
    assert responses[3]["result"]["isError"] is False
    payload = responses[3]["result"]["structuredContent"]
    assert any(r["rule_id"] == "MCP013" for r in payload["remmap_rules"])
    assert responses[4]["error"]["code"] == -32601


def test_jsonrpc_parse_error():
    stdin = io.StringIO("{not valid json\n")
    stdout = io.StringIO()
    run_stdio_server(stdin=stdin, stdout=stdout)
    resp = json.loads(stdout.getvalue().strip())
    assert resp["error"]["code"] == -32700
