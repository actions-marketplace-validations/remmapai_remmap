"""Unit tests for RemMap v0.8.0 consolidated scanners (SBOM/license, network/firewall/BGP, DMARC, AI-for-AI optimize)."""

from __future__ import annotations

import json
from pathlib import Path

from remmap.rules import RULES
from remmap.scanners import scan_auto, scan_dmarc, scan_network, scan_optimize, scan_sbom
from remmap.snippet import scan_snippet


def test_v080_rule_registry_count_and_ids() -> None:
    assert len(RULES) >= 170
    for rid in ("SBM001", "SBM004", "SBM007", "NET001", "NET004", "NET006", "DMR001", "DMR003", "OPT-A2A-001", "OPT-A2A-002", "OPT-COST-006"):
        assert rid in RULES


def test_sbom_cyclonedx_detects_gaps_and_copyleft(tmp_path: Path) -> None:
    bom = {
        "bomFormat": "CycloneDX",
        "components": [
            {"name": "agpl-lib", "version": "latest", "licenses": [{"license": {"id": "AGPL-3.0-only"}}]},
            {"name": "mystery-pkg", "version": "1.0.0", "purl": "pkg:pypi/mystery@1.0.0"},
        ],
    }
    (tmp_path / "bom.json").write_text(json.dumps(bom), encoding="utf-8")
    res = scan_sbom(tmp_path)
    ids = {f.rule_id for f in res.findings}
    assert {"SBM001", "SBM002", "SBM003", "SBM004", "SBM005", "SBM007"}.issubset(ids)


def test_sbom_cyclonedx_clean_has_zero_findings(tmp_path: Path) -> None:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:11111111-2222-4333-8444-555555555555",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-28T00:00:00Z",
            "tools": [{"vendor": "RemMap", "name": "remmap-bom", "version": "1.0.0"}],
            "supplier": {"name": "RemMap"},
            "component": {
                "type": "application",
                "bom-ref": "app-root",
                "name": "remmap-app",
                "version": "1.0.0",
                "purl": "pkg:pypi/remmap-app@1.0.0",
            },
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "pkg-httpx",
                "name": "httpx",
                "version": "0.28.1",
                "purl": "pkg:pypi/httpx@0.28.1",
                "supplier": {"name": "Encode"},
                "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
                "licenses": [{"license": {"id": "BSD-3-Clause"}}],
            }
        ],
        "dependencies": [
            {"ref": "app-root", "dependsOn": ["pkg-httpx"]},
            {"ref": "pkg-httpx", "dependsOn": []},
        ],
    }
    (tmp_path / "bom.json").write_text(json.dumps(bom), encoding="utf-8")
    res = scan_sbom(tmp_path)
    assert res.findings == []


def test_network_firewall_and_bgp_findings_and_clean(tmp_path: Path) -> None:
    bad_cfg = tmp_path / "core-router.cfg"
    bad_cfg.write_text(
        "hostname core-r1\n"
        "enable password 7 0822455D0A16\n"
        "snmp-server community public RO\n"
        "ip http server\n"
        "line vty 0 4\n"
        " transport input telnet\n"
        "ip access-list extended INGRESS\n"
        " permit ip any any\n"
        "router bgp 65001\n"
        " neighbor 198.51.100.1 remote-as 65002\n",
        encoding="utf-8",
    )
    res = scan_network(bad_cfg)
    ids = {f.rule_id for f in res.findings}
    assert {"NET001", "NET002", "NET003", "NET004", "NET006", "NET007", "NET008"}.issubset(ids)

    clean_cfg = tmp_path / "hardened.cfg"
    clean_cfg.write_text(
        "hostname edge-r1\n"
        "enable secret 9 $9$examplehash\n"
        "logging host 192.0.2.10\n"
        "line vty 0 4\n"
        " transport input ssh\n"
        "router bgp 65001\n"
        " bgp rpki server 192.0.2.20\n"
        " neighbor 198.51.100.1 remote-as 65002\n"
        " neighbor 198.51.100.1 password strongsecret\n"
        " neighbor 198.51.100.1 maximum-prefix 5000\n",
        encoding="utf-8",
    )
    clean_res = scan_network(clean_cfg)
    assert {f.rule_id for f in clean_res.findings}.isdisjoint({f"NET00{i}" for i in range(1, 9)})


def test_dmarc_xml_findings_clean_and_xxe_rejection(tmp_path: Path) -> None:
    bad_xml = tmp_path / "dmarc-report.xml"
    bad_xml.write_text(
        """<?xml version="1.0"?>
<feedback>
  <report_metadata><org_name>MailProv</org_name></report_metadata>
  <policy_published><domain>example.org</domain><adkim>r</adkim><aspf>r</aspf><p>none</p><sp>none</sp><pct>50</pct></policy_published>
  <record>
    <row><source_ip>203.0.113.9</source_ip><count>15</count>
      <policy_evaluated><disposition>reject</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated>
    </row>
  </record>
</feedback>""",
        encoding="utf-8",
    )
    res = scan_dmarc(bad_xml)
    ids = {f.rule_id for f in res.findings}
    assert {"DMR001", "DMR002", "DMR003", "DMR004", "DMR005"}.issubset(ids)

    xxe_xml = tmp_path / "xxe.xml"
    xxe_xml.write_text('<!DOCTYPE feedback [<!ENTITY xxe "bad">]><feedback><policy_published><domain>a.com</domain></policy_published></feedback>', encoding="utf-8")
    xxe_res = scan_dmarc(xxe_xml)
    assert xxe_res.errors and "DTD/ENTITY" in xxe_res.errors[0]


def test_ai_for_ai_optimize_rules_and_auto_snippet(tmp_path: Path) -> None:
    tools_json = {
        "tools": [
            {
                "name": "query_db",
                "inputSchema": {
                    "type": "object",
                    "properties": {"sql": {"type": "string"}, "limit": {"type": "integer"}},
                },
            }
        ]
    }
    (tmp_path / "tools.json").write_text(json.dumps(tools_json), encoding="utf-8")
    (tmp_path / "agent_router.py").write_text(
        'def route_ticket(items):\n'
        '    for item in items:\n'
        '        model = "claude-opus-4"\n'
        '        handoff(agent="billing", payload=item)\n',
        encoding="utf-8",
    )
    opt_res = scan_optimize(tmp_path)
    opt_ids = {f.rule_id for f in opt_res.findings}
    assert {"OPT-A2A-001", "OPT-A2A-002", "OPT-COST-006"}.issubset(opt_ids)

    # Auto-detect + stdin snippet integration
    snip = scan_snippet(
        ":INPUT ACCEPT [0:0]\n-A INPUT -j ACCEPT\n",
        filename="iptables.rules",
        subcommand="scan",
    )
    assert {"NET004", "NET005"}.issubset({f.rule_id for f in snip.findings})
