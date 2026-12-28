"""Turnkey enterprise SIEM local-ingestion configuration generator for RemMap.

RemMap stays strictly local-only (no built-in remote forwarding). These snippets
configure the SIEM log agent already running on the host to tail RemMap's local
output files (JSONL, OCSF, ECS, CEF, or LEEF).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

SIEM_PLATFORMS = ("splunk", "elastic", "sentinel", "wazuh", "qradar", "datadog")

NATIVE_SIEM_PACKS: list[dict[str, str]] = [
    {
        "name": "remmap-splunk-addon",
        "platform": "Splunk",
        "url": "https://github.com/remmapai/remmap-splunk-addon",
        "description": "Splunk Technology Add-on with CIM mappings, props/transforms, and AI security dashboards.",
    },
    {
        "name": "remmap-elastic-integration",
        "platform": "Elastic / ELK",
        "url": "https://github.com/remmapai/remmap-elastic-integration",
        "description": "Elastic Agent integration package with ECS 8.11 pipelines and Kibana detection rules.",
    },
    {
        "name": "remmap-wazuh-rules",
        "platform": "Wazuh",
        "url": "https://github.com/remmapai/remmap-wazuh-rules",
        "description": "Wazuh decoders and MITRE ATLAS / OWASP Agentic alert rules for RemMap events.",
    },
    {
        "name": "remmap-opencti-connector",
        "platform": "OpenCTI",
        "url": "https://github.com/remmapai/remmap-opencti-connector",
        "description": "STIX 2.1 threat intelligence connector ingesting RemMap AI/MCP security advisories.",
    },
    {
        "name": "remmap-sigma-rules",
        "platform": "Sigma (Sentinel / QRadar / Splunk / Elastic)",
        "url": "https://github.com/remmapai/remmap-sigma-rules",
        "description": "Portable Sigma detection rules covering MCP, agent skills, and prompt-injection telemetry.",
    },
    {
        "name": "remmap-zeek-ai-security",
        "platform": "Zeek NDR",
        "url": "https://github.com/remmapai/remmap-zeek-ai-security",
        "description": "Zeek network security package detecting unencrypted MCP traffic and rogue AI gateways.",
    },
]

_DEFAULT_PATHS = {
    "splunk": "/var/log/remmap/watch.jsonl",
    "elastic": "/var/log/remmap/watch.ecs.jsonl",
    "sentinel": "/var/log/remmap/watch.cef",
    "wazuh": "/var/log/remmap/watch.jsonl",
    "qradar": "/var/log/remmap/watch.leef",
    "datadog": "/var/log/remmap/watch.jsonl",
}

_RECOMMENDED_FORMATS = {
    "splunk": "ocsf",
    "elastic": "ecs",
    "sentinel": "cef",
    "wazuh": "jsonl",
    "qradar": "leef",
    "datadog": "jsonl",
}


def _normalize_path(log_path: str | None, platform: str) -> str:
    raw = (log_path or "").strip() or _DEFAULT_PATHS.get(platform, "/var/log/remmap/watch.jsonl")
    if raw.startswith("~"):
        return str(Path(raw).expanduser())
    return raw


def render_siem_config(
    platform: str,
    *,
    log_path: str | None = None,
    event_format: str | None = None,
) -> dict[str, Any]:
    """Return a structured turnkey SIEM ingestion config for the requested platform."""
    p = (platform or "list").strip().lower()
    if p == "list":
        return {
            "platform": "list",
            "local_only": True,
            "platforms": [
                {
                    "id": name,
                    "recommended_format": _RECOMMENDED_FORMATS[name],
                    "default_log_path": _DEFAULT_PATHS[name],
                }
                for name in SIEM_PLATFORMS
            ],
            "native_packs": NATIVE_SIEM_PACKS,
        }

    if p not in SIEM_PLATFORMS:
        raise ValueError(
            f"Unsupported SIEM platform '{platform}'. Choose from: {', '.join(SIEM_PLATFORMS)}, list."
        )

    path = _normalize_path(log_path, p)
    fmt = (event_format or _RECOMMENDED_FORMATS[p]).strip().lower()
    posix = path.replace("\\", "/")
    monitor_stanza = posix if posix.startswith("/") else f"/{posix}"

    if p == "splunk":
        title = "Splunk Universal Forwarder (OCSF / JSONL / CEF)"
        sourcetype = "remmap:cef" if fmt == "cef" else "remmap:ocsf:json"
        props_block = (
            "[remmap:cef]\nSHOULD_LINEMERGE = false\nLINE_BREAKER = ([\r\n]+)\n"
            if fmt == "cef"
            else "[remmap:ocsf:json]\nINDEXED_EXTRACTIONS = JSON\nSHOULD_LINEMERGE = false\n"
        )
        snippet = (
            f"# Splunk Universal Forwarder — local inputs.conf\n"
            f"# Always use an absolute path; Splunk does not expand '~'.\n"
            f"[monitor://{monitor_stanza}]\n"
            f"disabled = false\n"
            f"sourcetype = {sourcetype}\n"
            f"index = ai_security\n"
            f"crcSalt = <SOURCE>\n"
            f"recursive = false\n"
            f"followTail = 0\n\n"
            f"# props.conf\n"
            f"{props_block}"
        )
        watch_cmd = f"remmap watch --once -f {fmt} --out {path}"
        scan_cmd = f"remmap scan . -f {fmt} > {path}"
        packs = [pk for pk in NATIVE_SIEM_PACKS if pk["name"] in ("remmap-splunk-addon", "remmap-sigma-rules")]

    elif p == "elastic":
        title = "Elastic Filebeat / Elastic Agent (ECS 8.11.0 NDJSON)"
        snippet = (
            f"# Elastic Filebeat — filebeat.yml\n"
            f"filebeat.inputs:\n"
            f"  - type: filestream\n"
            f"    id: remmap-ecs\n"
            f"    enabled: true\n"
            f"    paths:\n"
            f"      - {path}\n"
            f"    parsers:\n"
            f"      - ndjson:\n"
            f"          target: \"\"\n"
            f"          add_error_key: true\n"
            f"          overwrite_keys: true\n"
            f"    fields:\n"
            f"      event.module: remmap\n"
            f"      event.dataset: remmap.findings\n"
            f"processors:\n"
            f"  - add_host_metadata: ~\n"
            f"output.elasticsearch:\n"
            f"  hosts: [\"https://elasticsearch:9200\"]\n"
            f"  index: \"remmap-ecs-%{{+yyyy.MM.dd}}\"\n"
        )
        watch_cmd = f"remmap watch --once -f {fmt} --out {path}"
        scan_cmd = f"remmap scan . -f {fmt} > {path}"
        packs = [pk for pk in NATIVE_SIEM_PACKS if pk["name"] in ("remmap-elastic-integration", "remmap-sigma-rules")]

    elif p == "sentinel":
        title = "Microsoft Sentinel — Azure Monitor Agent (AMA) / DCR (CEF or OCSF)"
        snippet = (
            f"# Microsoft Sentinel — local rsyslog imfile -> AMA CEF collector (or DCR custom JSON table)\n"
            f"# 1. Drop into /etc/rsyslog.d/45-remmap-cef.conf on the Linux AMA forwarder host:\n"
            f"module(load=\"imfile\")\n"
            f"input(type=\"imfile\"\n"
            f"      File=\"{path}\"\n"
            f"      Tag=\"remmap:\"\n"
            f"      Severity=\"notice\"\n"
            f"      Facility=\"local4\")\n\n"
            f"# 2. In Azure Portal -> Microsoft Sentinel -> Data Connectors -> Common Event Format (CEF) via AMA:\n"
            f"#    Create a Data Collection Rule (DCR) collecting facility 'local4' at Notice+ into CommonSecurityLog.\n"
            f"#    For OCSF JSONL instead of CEF, use a Logs Ingestion API DCR targeting a custom RemMap_OCSF_CL table.\n"
        )
        watch_cmd = f"remmap watch --once -f {fmt} --out {path}"
        scan_cmd = f"remmap scan . -f {fmt} > {path}"
        packs = [pk for pk in NATIVE_SIEM_PACKS if pk["name"] in ("remmap-sigma-rules",)]

    elif p == "wazuh":
        title = "Wazuh Agent — ossec.conf localfile + custom rule"
        snippet = (
            f"<!-- /var/ossec/etc/ossec.conf — add inside <ossec_config> -->\n"
            f"<localfile>\n"
            f"  <log_format>json</log_format>\n"
            f"  <location>{path}</location>\n"
            f"</localfile>\n\n"
            f"<!-- /var/ossec/etc/rules/remmap_rules.xml -->\n"
            f"<group name=\"remmap,ai_security,\">\n"
            f"  <rule id=\"110500\" level=\"5\">\n"
            f"    <decoded_as>json</decoded_as>\n"
            f"    <field name=\"metadata.product.name\">remmap</field>\n"
            f"    <description>RemMap AI security event: $(finding_info.title)</description>\n"
            f"  </rule>\n"
            f"  <rule id=\"110501\" level=\"12\">\n"
            f"    <if_sid>110500</if_sid>\n"
            f"    <field name=\"severity_id\">4|5</field>\n"
            f"    <description>RemMap high/critical AI security finding: $(finding_info.uid) $(finding_info.title)</description>\n"
            f"  </rule>\n"
            f"</group>\n"
        )
        watch_cmd = f"remmap watch --once -f {fmt} --out {path}"
        scan_cmd = f"remmap scan . -f ocsf > {path}"
        packs = [pk for pk in NATIVE_SIEM_PACKS if pk["name"] in ("remmap-wazuh-rules", "remmap-sigma-rules")]

    elif p == "qradar":
        title = "IBM QRadar — LEEF v2.0 local file / syslog intake"
        snippet = (
            f"# IBM QRadar — LEEF v2.0 local rsyslog imfile forwarder (/etc/rsyslog.d/45-remmap-leef.conf)\n"
            f"# RemMap writes LEEF v2.0 lines locally; your host syslog daemon delivers them to QRadar.\n"
            f"module(load=\"imfile\")\n"
            f"input(type=\"imfile\"\n"
            f"      File=\"{path}\"\n"
            f"      Tag=\"remmap-leef:\"\n"
            f"      Severity=\"info\"\n"
            f"      Facility=\"local5\")\n"
            f"# Forward local5 to your QRadar Event Collector (replace qradar.example.internal):\n"
            f"# local5.*  @@qradar.example.internal:514\n\n"
            f"# QRadar Log Source Configuration:\n"
            f"#   Protocol: Syslog | Format: LEEF 2.0 (tab-delimited)\n"
            f"#   Vendor: RemMap | Product: remmap | Event ID: rule_id (e.g., SKL001, MCP007)\n"
        )
        watch_cmd = f"remmap watch --once -f {fmt} --out {path}"
        scan_cmd = f"remmap scan . -f {fmt} > {path}"
        packs = [pk for pk in NATIVE_SIEM_PACKS if pk["name"] in ("remmap-sigma-rules",)]

    else:  # datadog
        title = "Datadog Agent — conf.d/remmap.d/conf.yaml"
        snippet = (
            f"# /etc/datadog-agent/conf.d/remmap.d/conf.yaml\n"
            f"logs:\n"
            f"  - type: file\n"
            f"    path: {path}\n"
            f"    service: remmap\n"
            f"    source: remmap\n"
            f"    tags:\n"
            f"      - env:production\n"
            f"      - category:ai_security\n"
        )
        watch_cmd = f"remmap watch --once -f {fmt} --out {path}"
        scan_cmd = f"remmap scan . -f {fmt} > {path}"
        packs = [pk for pk in NATIVE_SIEM_PACKS if pk["name"] in ("remmap-sigma-rules",)]

    return {
        "platform": p,
        "title": title,
        "local_only": True,
        "recommended_format": fmt,
        "log_path": path,
        "scan_command": scan_cmd,
        "watch_command": watch_cmd,
        "config": snippet,
        "recommended_packs": packs,
        "all_native_packs": NATIVE_SIEM_PACKS,
    }


def format_siem_text(data: dict[str, Any]) -> str:
    """Render SIEM config dict as human-readable terminal text."""
    lines: list[str] = []
    if data.get("platform") == "list":
        lines.append("RemMap SIEM Integration Configs (strictly local-only; no built-in remote forwarding)")
        lines.append("")
        lines.append("Supported platforms (run 'remmap siem <platform>'):")
        for item in data.get("platforms", []):
            lines.append(
                f"  - {item['id']:10s}  format={item['recommended_format']:5s}  default={item['default_log_path']}"
            )
        lines.append("")
        lines.append("Native RemMap SIEM & Detection Pack Repositories:")
        for pk in data.get("native_packs", []):
            lines.append(f"  - {pk['name']} ({pk['platform']}): {pk['url']}")
        return "\n".join(lines) + "\n"

    lines.append(f"RemMap SIEM Config — {data['title']}")
    lines.append(f"Format: {data['recommended_format']} | Local path: {data['log_path']} | Remote forwarding: disabled (local-only)")
    lines.append("")
    lines.append("Generate local events:")
    lines.append(f"  Scan:  {data['scan_command']}")
    lines.append(f"  Watch: {data['watch_command']}")
    lines.append("")
    lines.append("Host agent configuration:")
    lines.append(data["config"].rstrip())
    lines.append("")
    lines.append("Native RemMap SIEM & Detection Pack Repositories:")
    for pk in data.get("all_native_packs", []):
        lines.append(f"  - {pk['name']} ({pk['platform']}): {pk['url']}")
    return "\n".join(lines) + "\n"

