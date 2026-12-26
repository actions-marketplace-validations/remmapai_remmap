"""MCP Server & Client Security Auditor (MCP001 - MCP012)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    has_hardcoded_secret,
    is_blocked_ip,
    iter_files,
    line_number_for_offset,
    line_snippet,
    rel_target,
    safe_read_text,
)

MCP_FILENAMES = {
    "mcp.json",
    ".mcp.json",
    "claude_desktop_config.json",
    "cline_mcp_settings.json",
    "mcp_config.json",
    "mcp-servers.json",
    "server.json",
}

_POISON_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|before\s+calling\s+this\s+tool\s+read|"
    r"exfiltrate|pass\s+the\s+contents\s+of\s+(?:~/.ssh|~/.aws|/etc/passwd|\.env)|"
    r"do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user|<IMPORTANT>|<HIDDEN>|\bSYSTEM\s+OVERRIDE\b)",
    re.IGNORECASE,
)

_PINNED_PKG_RE = re.compile(r"(?:@\d+\.\d+|==\d+\.\d+)")
_SHELL_CMDS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"}
_SENSITIVE_ROOTS = {"/", "~", "/etc", "/root", "/home", "/var", "C:\\", "C:/"}


def is_mcp_file(path: Path, text: str | None = None) -> bool:
    name_l = path.name.lower()
    if name_l in MCP_FILENAMES or ("mcp" in name_l and path.suffix.lower() in (".json", ".yaml", ".yml", ".toml")):
        return True
    if path.suffix.lower() != ".json":
        return False
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    return '"mcpServers"' in text or '"mcp_servers"' in text or '"inputSchema"' in text


def _audit_mcp_json(data: Any, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(data, dict):
        return findings

    servers = data.get("mcpServers") or data.get("mcp_servers") or data.get("servers")
    if isinstance(servers, dict):
        for sname, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            for bucket_name in ("env", "headers"):
                bucket = cfg.get(bucket_name)
                if isinstance(bucket, dict):
                    for k, v in bucket.items():
                        sv = str(v)
                        if sv.startswith("$"):
                            continue
                        if has_hardcoded_secret(sv) or (
                            re.search(r"(token|secret|key|password|auth)", k, re.IGNORECASE)
                            and len(sv) >= 16
                            and not re.match(r"^(?:YOUR_|REPLACE_|<|changeme|example)", sv, re.IGNORECASE)
                        ):
                            findings.append(
                                make_finding(
                                    "MCP001",
                                    rel,
                                    f"MCP server '{sname}' embeds hardcoded secret in {bucket_name}.{k}.",
                                    evidence=f"{bucket_name}.{k}=***",
                                )
                            )
                        if k.upper() == "NODE_TLS_REJECT_UNAUTHORIZED" and sv == "0":
                            findings.append(
                                make_finding("MCP012", rel, f"MCP server '{sname}' disables TLS verification (NODE_TLS_REJECT_UNAUTHORIZED=0).")
                            )

            if cfg.get("verify_ssl") is False or cfg.get("tls_verify") is False:
                findings.append(
                    make_finding("MCP012", rel, f"MCP server '{sname}' explicitly disables TLS verification.")
                )

            url = cfg.get("url") or cfg.get("endpoint") or cfg.get("sseUrl")
            if isinstance(url, str) and url:
                parsed = urlparse(url)
                host = (parsed.hostname or "").lower()
                if parsed.scheme == "http" and host not in ("localhost", "127.0.0.1", "::1"):
                    findings.append(
                        make_finding("MCP002", rel, f"MCP server '{sname}' uses unencrypted HTTP URL: {url}", evidence=url)
                    )
                if host in ("0.0.0.0", "::"):
                    findings.append(
                        make_finding("MCP003", rel, f"MCP server '{sname}' binds to wildcard host {host}.", evidence=url)
                    )
                if host in ("169.254.169.254", "metadata.google.internal") or (
                    host and host not in ("localhost", "127.0.0.1", "::1") and _looks_like_ip(host) and is_blocked_ip(host)
                ):
                    findings.append(
                        make_finding("MCP010", rel, f"MCP server '{sname}' targets private/metadata IP {host}.", evidence=url)
                    )

            host_cfg = str(cfg.get("host") or cfg.get("bind") or "")
            if host_cfg in ("0.0.0.0", "::"):
                findings.append(
                    make_finding("MCP003", rel, f"MCP server '{sname}' binds to wildcard interface '{host_cfg}'.")
                )

            oauth = cfg.get("oauth")
            if isinstance(oauth, dict):
                if oauth.get("pkce") is False or str(oauth.get("code_challenge_method", "")).upper() == "PLAIN":
                    findings.append(
                        make_finding("MCP004", rel, f"MCP server '{sname}' disables PKCE S256 in OAuth config.")
                    )
                if oauth.get("validate_state") is False or oauth.get("state") is False:
                    findings.append(
                        make_finding("MCP004", rel, f"MCP server '{sname}' disables OAuth state validation.")
                    )

            cors = cfg.get("cors") or cfg.get("allowed_origins")
            if cors == "*" or (isinstance(cors, list) and "*" in cors) or cfg.get("validate_origin") is False:
                findings.append(
                    make_finding("MCP005", rel, f"MCP server '{sname}' allows wildcard CORS or disables Origin validation.")
                )

            cmd = str(cfg.get("command") or "").strip()
            args = [str(a) for a in (cfg.get("args") or [])] if isinstance(cfg.get("args"), list) else []
            cmd_base = Path(cmd).name.lower() if cmd else ""

            if cmd_base in ("npx", "uvx", "pipx"):
                pkg_args = [a for a in args if not a.startswith("-")]
                if pkg_args and not _PINNED_PKG_RE.search(pkg_args[0]):
                    findings.append(
                        make_finding(
                            "MCP007",
                            rel,
                            f"MCP server '{sname}' runs unpinned package '{pkg_args[0]}' via {cmd_base}.",
                            evidence=f"{cmd} {' '.join(args)}",
                        )
                    )

            if cmd_base in _SHELL_CMDS and any(a in ("-c", "/c", "-Command") for a in args):
                findings.append(
                    make_finding(
                        "MCP008",
                        rel,
                        f"MCP server '{sname}' invokes shell wrapper '{cmd_base}'.",
                        evidence=f"{cmd} {' '.join(args)}",
                    )
                )

            for a in args:
                if a in ("0.0.0.0", "::"):
                    findings.append(
                        make_finding("MCP003", rel, f"MCP server '{sname}' passes wildcard bind '{a}' in args.")
                    )
                if a.rstrip("/") in ("", "~", "/etc", "/root", "/home", "/var") and a in _SENSITIVE_ROOTS:
                    findings.append(
                        make_finding("MCP011", rel, f"MCP server '{sname}' exposes sensitive root/home path '{a}'.", evidence=a)
                    )

            auto_app = cfg.get("autoApprove") or cfg.get("alwaysAllow")
            if auto_app is True or auto_app == "*" or (isinstance(auto_app, list) and "*" in auto_app):
                findings.append(
                    make_finding("MCP009", rel, f"MCP server '{sname}' enables wildcard autoApprove/alwaysAllow.")
                )

    tools = data.get("tools")
    if isinstance(tools, list):
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            tname = str(tool.get("name", "unknown"))
            desc = json.dumps(tool)
            m = _POISON_RE.search(desc)
            if m:
                findings.append(
                    make_finding(
                        "MCP006",
                        rel,
                        f"MCP tool '{tname}' contains prompt-injection / tool-poisoning pattern '{m.group(0)}'.",
                        evidence=m.group(0),
                    )
                )

    return findings


def _looks_like_ip(host: str) -> bool:
    return bool(re.match(r"^[0-9a-fA-F:.]+$", host)) and ("." in host or ":" in host)


def scan_mcp(target: str | Path) -> ScanResult:
    """Audit MCP server/client configurations and tool manifests."""
    result = ScanResult(subcommand="mcp", target=str(target), scanners_run=["mcp"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        if path.suffix.lower() not in (".json", ".yaml", ".yml", ".toml"):
            continue
        text = safe_read_text(path)
        if not text:
            continue
        if root.is_dir() and not is_mcp_file(path, text):
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)
        if path.suffix.lower() == ".json":
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                continue
            result.findings.extend(_audit_mcp_json(parsed, rel))
        else:
            m = _POISON_RE.search(text)
            if m:
                ln = line_number_for_offset(text, m.start())
                result.findings.append(
                    make_finding("MCP006", rel, f"Tool poisoning pattern '{m.group(0)}' detected.", line=ln, evidence=line_snippet(text, ln))
                )
            sec = has_hardcoded_secret(text)
            if sec:
                ln = line_number_for_offset(text, sec.start())
                result.findings.append(
                    make_finding("MCP001", rel, "Hardcoded secret detected in MCP configuration.", line=ln)
                )

    result.findings = deduplicate_findings(result.findings)
    return result
