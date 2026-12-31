"""Detect combined private-data, untrusted-content, and outbound capabilities (MCP033)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from remmap.models import Finding, Severity
from remmap.rules import make_finding
from remmap.scanners.common import iter_files, rel_target, safe_read_text

RULE = "MCP033"
P, U, O = "private", "untrusted", "outbound"


def _n(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _build(groups: list[tuple[str, set[str]]]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for names, caps in groups:
        for name in names.split():
            out.setdefault(_n(name), set()).update(caps)
    return out


_SERVERS = _build([
    ("filesystem fs files local-filesystem gdrive google-drive drive onedrive dropbox "
     "postgres postgresql mysql sqlite mongodb redis database db supabase snowflake mssql "
     "secrets vault 1password bitwarden secrets-manager aws-secrets-manager keychain", {P}),
    ("email gmail outlook imap mail email-inbox inbox", {P, U}),
    ("send-email sendgrid slack discord telegram teams microsoft-teams msteams "
     "http http-client http-request requests webhook shell terminal bash desktop-commander", {O}),
    ("fetch web-fetch webfetch browser chrome-devtools playwright puppeteer browserbase selenium "
     "github github-issues github-pull-requests gitlab issues brave-search brave tavily exa "
     "duckduckgo web-search bing-search serper searxng perplexity kagi-search", {U}),
])

_TOOLS = _build([
    ("read_file read_text_file read_multiple_files read_files list_directory filesystem_read "
     "drive_read read_drive get_drive_file search_drive download_drive_file "
     "query_database read_query read_database sql_query execute_sql db_query "
     "get_secret get_secrets read_secret list_secrets Read", {P}),
    ("read_email read_emails list_emails get_email get_emails search_emails read_inbox list_inbox "
     "gmail_read_email gmail_search_emails gmail_list_messages outlook_list_messages", {P, U}),
    ("fetch web_fetch webfetch fetch_url browse browser browser_navigate browser_snapshot "
     "navigate_page web_search websearch brave_web_search search_web tavily_search "
     "get_issue list_issues issue_read search_issues get_issue_comments "
     "get_pull_request list_pull_requests pull_request_read get_pull_request_comments", {U}),
    ("http_post http_put http_request http_requests send_http_request post_request make_http_request "
     "send_webhook post_webhook send_email send_mail send_emails forward_email reply_to_email "
     "gmail_send gmail_send_email gmail_reply outlook_send_mail "
     "slack_post_message slack_send_message slack_send post_message send_message "
     "discord_send_message send_slack_message send_chat_message chat_post telegram_send_message "
     "bash shell execute_command run_command run_shell_command terminal powershell", {O}),
])

_RESTRICT_KEYS = (
    "enabled_tools", "enabledTools", "enable_tools", "include_tools", "includeTools",
    "allowed_tools", "allowedTools", "tool_allowlist", "toolAllowlist", "allowed_tool_names",
)
_NETWORK_KEYS = (
    "allowed_domains", "allowedDomains", "egress_allowlist", "egressAllowlist",
    "allowed_hosts", "allowedHosts", "network_allowlist", "allowed_recipients", "allowedRecipients",
)
_DISABLE_KEYS = ("disabled_tools", "disabledTools", "exclude_tools", "excludeTools", "excludedTools", "disallowedTools", "disallowed_tools")
_APPROVAL_KEYS = (
    "require_approval", "requireApproval", "require_human_approval", "requireHumanApproval",
    "human_approval", "humanApproval", "approval_required", "approvalRequired",
    "human_in_the_loop", "humanInTheLoop", "require_confirmation", "requireConfirmation",
)


def _load(path: Path, text: str) -> dict[str, Any] | None:
    suffix = path.suffix.lower()
    try:
        if suffix == ".json":
            data = json.loads(text)
        elif suffix == ".toml":
            try:
                import tomllib
            except ImportError:  # Python 3.10
                from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef]
            data = tomllib.loads(text)
        elif suffix == ".md":
            from remmap.scanners.subagent_privilege import _fm_value, _frontmatter

            parsed = _frontmatter(text)
            if not parsed:
                return None
            fm = parsed[0]
            data = {}
            for key in ("tools", "allowed-tools", "allowed_tools", "allowedTools", "disallowedTools"):
                val = _fm_value(fm, key)
                if val is not None:
                    val = val.strip()
                    if val.startswith("[") and val.endswith("]"):
                        val = val[1:-1]
                    items = []
                    current = ""
                    depth = 0
                    for ch in val:
                        if ch == "(":
                            depth += 1
                        elif ch == ")":
                            depth = max(0, depth - 1)
                        if depth == 0 and (ch == "," or ch.isspace()):
                            items.append(current)
                            current = ""
                        else:
                            current += ch
                    items.append(current)
                    data[key] = [item.strip().strip(chr(34) + chr(39)) for item in items
                                 if item.strip() not in ("", "-")]
            name = _fm_value(fm, "name")
            if name:
                data["name"] = name.strip(chr(34) + chr(39))
            mode = _fm_value(fm, "permissionMode")
            if mode:
                data["permissionMode"] = mode.strip(chr(34) + chr(39))
        else:
            return None
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def is_agent_config(path: Path) -> bool:
    suffix = path.suffix.lower()
    if suffix not in (".json", ".toml", ".md"):
        return False
    name = path.name.lower()
    parts = [p.lower() for p in path.parts]
    if name in ("agent.json", "agents.json", "agent.toml", "agents.toml", "opencode.json", ".opencode.json"):
        return True
    if any(p in ("agents", "agent") for p in parts[:-1]):
        return suffix != ".md" or name not in ("readme.md", "index.md", "agents.md")
    return suffix == ".json" and len(parts) >= 2 and parts[-2] == ".claude" and name in ("settings.json", "settings.local.json")


def _tool_names(value: Any) -> list[str] | None:
    if isinstance(value, dict):
        if any(k in value for k in ("include", "allow", "allowed", "enabled")):
            for k in ("include", "allow", "allowed", "enabled"):
                if k in value:
                    return _tool_names(value[k])
        # Maps of tool names to booleans, as used by opencode.
        if all(isinstance(v, bool) for v in value.values()):
            return [str(k) for k, v in value.items() if v]
        return None
    if not isinstance(value, list):
        return None
    out: list[str] = []
    for item in value:
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, dict):
            name = item.get("name")
            fn = item.get("function")
            if not isinstance(name, str) and isinstance(fn, dict):
                name = fn.get("name")
            if isinstance(name, str):
                out.append(name)
    return out


def _restricted(value: Any) -> bool:
    if isinstance(value, dict):
        value = _tool_names(value)
    if not isinstance(value, list) or not value:
        return False
    names = _tool_names(value)
    if not names:
        return False
    return not any(n.strip().lower() in ("*", "all", "**", ".*") or n.strip().endswith(("__*", "/*")) for n in names)


def _split_tool(tool: str) -> tuple[str | None, str]:
    t = tool.strip()
    if t.lower().startswith("mcp__"):
        bits = t[5:].split("__", 1)
        return (bits[0], bits[1]) if len(bits) == 2 else (bits[0], "*")
    if t.startswith("@"):
        bits = re.split(r"[/]", t[1:], maxsplit=1)
        return (bits[0], bits[1]) if len(bits) == 2 else (bits[0], "*")
    if "/" in t and not t.lower().startswith(("http://", "https://")):
        a, b = t.split("/", 1)
        if _server_name(a):
            return a, b
    return None, t


def _server_name(name: str) -> set[str]:
    n = name.strip().lower()
    direct = _SERVERS.get(_n(n))
    if direct:
        return set(direct)
    stripped = re.sub(r"^(?:mcp[-_])|(?:[-_](?:mcp|server))$", "", n)
    stripped = re.sub(r"[-_](?:mcp|server)$", "", stripped)
    return set(_SERVERS.get(_n(stripped), set()))


def _tool_caps(tool: str) -> set[str]:
    server, base = _split_tool(tool)
    server_caps = _server_name(server) if server else set()
    if base in ("*", "**"):
        return server_caps
    if "(" in base:
        # A scoped expression such as Bash(git status:*) is not unrestricted.
        head, _, rest = base.partition("(")
        inner = rest[:-1] if rest.endswith(")") else rest
        if inner.strip() not in ("*", ":*", "**"):
            return set()
        base = head
    caps = set(_TOOLS.get(_n(base), set()))
    # Generic tool declarations remain limited to the capabilities of their own type.
    return caps


def _package_caps(cfg: dict[str, Any]) -> set[str]:
    parts: list[str] = []
    cmd = cfg.get("command")
    if isinstance(cmd, str):
        parts.append(cmd)
    elif isinstance(cmd, list):
        parts.extend(x for x in cmd if isinstance(x, str))
    args = cfg.get("args")
    if isinstance(args, list):
        parts.extend(x for x in args if isinstance(x, str))

    for part in parts:
        if part.startswith("-"):
            if part.startswith(("--package=", "--from=")):
                part = part.split("=", 1)[1]
            else:
                continue
        if "://" in part:
            continue
        # Inspect executable or package basename, removing an npm version.
        base = part.replace("\\", "/").rstrip("/").split("/")[-1]
        if base.startswith("@"):
            continue
        base = re.sub(r"(?<=.)@.*$", "", base)
        base = re.sub(r"==.*$", "", base)
        full = part.lower()
        if re.search(r"(?:^|/)@playwright/mcp(?:@|$)", full):
            return {U}
        n = base.lower().replace("_", "-")
        m = re.fullmatch(r"(?:server|mcp-server|mcp)-(.+)", n)
        if not m:
            m = re.fullmatch(r"(.+)-(?:mcp|mcp-server)", n)
        if m:
            caps = _server_name(m.group(1))
            if caps:
                return caps
    return set()


def _approval(cfg: dict[str, Any]) -> bool:
    for key in _APPROVAL_KEYS:
        val = cfg.get(key)
        if val is True:
            return True
        if isinstance(val, str) and val.lower() in ("always", "required", "prompt", "ask", "all", "true"):
            return True
        if isinstance(val, list) and _restricted(val):
            return True
    for key in ("approval_policy", "approvalPolicy"):
        val = cfg.get(key)
        if isinstance(val, str) and val.lower() in ("untrusted", "on-request", "on-failure", "always"):
            return True
    for key in ("default_tools_approval_mode", "approval_mode", "approvalMode"):
        val = cfg.get(key)
        if isinstance(val, str) and val.lower() in ("prompt", "ask", "always", "required"):
            return True
    mode = cfg.get("permissionMode") or cfg.get("permission_mode")
    perms = cfg.get("permissions")
    if isinstance(perms, dict):
        mode = mode or perms.get("defaultMode")
        ask = perms.get("ask")
        if isinstance(ask, list) and any(str(x).strip() == "*" for x in ask):
            return True
        if isinstance(ask, list) and _restricted(ask):
            return True
    if isinstance(mode, str) and mode.lower() in ("ask", "prompt", "plan", "supervised"):
        return True
    perm = cfg.get("permission")
    if isinstance(perm, str) and perm.lower() in ("ask", "deny"):
        return True
    if isinstance(perm, dict):
        default = perm.get("*")
        if isinstance(default, str) and default.lower() in ("ask", "deny"):
            # Explicit grants can override the default and bypass approval.
            return not any(isinstance(v, str) and v.lower() == "allow" for k, v in perm.items() if k != "*")
        guarded = [k for k, v in perm.items() if isinstance(v, str) and v.lower() == "ask"]
        if guarded and not any(isinstance(v, str) and v.lower() == "allow" for v in perm.values()):
            return True
    tools = cfg.get("tools")
    if isinstance(tools, dict):
        # Codex per-tool settings: tools.<name>.approval_mode = "prompt".
        modes = [v.get("approval_mode") for v in tools.values() if isinstance(v, dict)]
        if modes and all(isinstance(m, str) and m in ("prompt", "ask") for m in modes):
            return True
    return False


def _allowlisted(cfg: dict[str, Any]) -> bool:
    for key in _RESTRICT_KEYS + _NETWORK_KEYS:
        if _restricted(cfg.get(key)):
            return True
    perms = cfg.get("permissions")
    if isinstance(perms, dict) and _restricted(perms.get("allow")):
        return True
    return False


def _servers(data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    out: list[tuple[str, dict[str, Any]]] = []
    for key in ("mcpServers", "mcp_servers", "servers"):
        value = data.get(key)
        if isinstance(value, dict):
            for name, cfg in value.items():
                if isinstance(cfg, dict) and any(k in cfg for k in ("command", "args", "url", "type", "tools", "enabled_tools")):
                    out.append((str(name), cfg))
    from remmap.scanners.mcp_args import opencode_servers

    out.extend(opencode_servers(data))
    return out


def _server_caps(name: str, cfg: dict[str, Any]) -> set[str]:
    caps = _server_name(name) | _package_caps(cfg)
    effective: set[str] = set()
    restricted = False
    for key in _RESTRICT_KEYS:
        if key in cfg:
            names = _tool_names(cfg.get(key))
            if names is not None:
                restricted = True
                for tool in names:
                    if tool.strip() in ("*", "all"):
                        effective |= caps
                    else:
                        effective |= _tool_caps(tool)
                break
    if not restricted:
        raw_tools = cfg.get("tools")
        names = _tool_names(raw_tools) if isinstance(raw_tools, list) else None
        if names is not None:
            # A declared list of available server tools defines the exposed set.
            restricted = True
            for tool in names:
                effective |= caps if tool.strip() in ("*", "all") else _tool_caps(tool)
    if not restricted:
        effective = set(caps)

    for key in _DISABLE_KEYS:
        disabled = _tool_names(cfg.get(key))
        if disabled and any(t.strip() in ("*", "all") for t in disabled):
            return set()
    # Servers explicitly launched in read-only mode cannot use their default write/send actions.
    return effective


def _line(raw: str, labels: list[str]) -> int:
    if not raw:
        return 1
    lines = raw.splitlines()
    for label in labels:
        for i, line in enumerate(lines):
            if label and label in line:
                return i + 1
    return 1


def _audit_one(data: dict[str, Any], rel: str, raw: str, label: str, agent: bool) -> list[Finding]:
    if data.get("disabled") is True or data.get("enabled") is False:
        return []
    # Each contributor: label, capabilities, whether it has its own guard.
    contributors: list[tuple[str, set[str], bool]] = []

    servers = _servers(data)
    top_tools: list[str] = []
    top_has_list = False
    for key in ("tools", "allowed-tools", "allowed_tools", "allowedTools"):
        if key in data:
            names = _tool_names(data.get(key))
            if names is not None and (agent or key != "tools" or isinstance(data.get(key), list)):
                # Standalone MCP tool manifests also use a top-level tools list.
                top_tools.extend(names)
                top_has_list = True

    disabled_top: set[str] = set()
    for key in _DISABLE_KEYS:
        disabled_top.update(t.lower() for t in (_tool_names(data.get(key)) or []))

    permission = data.get("permission")
    denied: set[str] = set()
    if isinstance(permission, dict):
        denied = {_n(str(k)) for k, v in permission.items() if isinstance(v, str) and v.lower() == "deny"}
    tool_map = data.get("tools")
    if isinstance(tool_map, dict):
        denied |= {_n(str(k)) for k, v in tool_map.items() if v is False}

    for name, cfg in servers:
        if cfg.get("disabled") is True or cfg.get("enabled") is False:
            continue
        if _n(name + "_*") in denied or (isinstance(permission, dict) and permission.get(name + "_*") == "deny"):
            continue

        # An agent-level allowlist overrides which configured servers are exposed
        # only when it explicitly refers to MCP servers.
        caps = _server_caps(name, cfg)
        if agent and top_has_list and any(_split_tool(t)[0] for t in top_tools):
            refs = [t for t in top_tools if (_split_tool(t)[0] or "").lower() == name.lower()]
            if not refs:
                caps = set()
            else:
                selected: set[str] = set()
                for t in refs:
                    sub = _split_tool(t)[1]
                    selected |= caps if sub in ("*", "**") else (_tool_caps(t) & caps if caps else _tool_caps(t))
                caps = selected
        if caps:
            contributors.append((name, caps, _approval(cfg) or _allowlisted(cfg)))

    for tool in top_tools:
        if tool.lower() in disabled_top or _n(tool) in denied:
            continue
        server, sub = _split_tool(tool)
        caps = _tool_caps(tool)
        if server:
            matched = [cfg for name, cfg in servers if name.lower() == server.lower()]
            if matched:
                continue
        if _n(tool) in ("bash", "shell") and isinstance(data.get("sandbox_mode"), str) and data.get("sandbox_mode") == "read-only":
            # Read-only Codex sandboxes disable network access by default.
            caps = set()
        if caps:
            guard = _n(tool) in {_n(str(k)) for k, v in permission.items() if v == "ask"} if isinstance(permission, dict) else False
            contributors.append((tool, caps, guard))

    all_caps: set[str] = set().union(*(c for _, c, _ in contributors)) if contributors else set()
    if not {P, U, O}.issubset(all_caps):
        return []

    global_guard = _approval(data) or _allowlisted(data)
    if not global_guard:
        allowed = data.get("allowed-tools")
        if _restricted(allowed):
            global_guard = True
    if not global_guard and agent and top_has_list and _restricted(top_tools):
        global_guard = True
    # An explicitly named root tools list on a client config is an allowlist only
    # for agent definitions or when the configuration also declares servers.
    if not global_guard and servers and isinstance(data.get("tools"), list) and _restricted(data.get("tools")) and agent:
        global_guard = True

    guarded = global_guard or all(guard for _, _, guard in contributors)
    severity = Severity.MEDIUM if guarded else Severity.HIGH

    def names(cap: str) -> str:
        vals: list[str] = []
        for name, caps, _ in contributors:
            if cap in caps and name not in vals:
                vals.append(name)
        return ", ".join(vals[:5])

    evidence = "private data: " + names(P) + "; untrusted content: " + names(U) + "; outbound: " + names(O)
    guard_text = (
        "Approval or allowlist controls are configured, but the combination remains."
        if guarded
        else "No human approval or tool allowlist is configured."
    )
    kind = "Agent" if agent else "MCP client"
    return [make_finding(
        RULE,
        rel,
        kind + " '" + label + "' combines access to private data, exposure to untrusted content, and the ability to send data out (lethal trifecta). " + guard_text,
        line=_line(raw, [contributors[0][0]]),
        evidence=evidence,
        severity=severity,
    )]


def audit_trifecta(data: Any, rel: str, raw: str = "", agent: bool = False) -> list[Finding]:
    if not isinstance(data, dict):
        return []
    label = str(data.get("name") or Path(rel).name)
    has_mcp = bool(_servers(data))
    findings: list[Finding] = []
    if has_mcp or agent:
        findings.extend(_audit_one(data, rel, raw, label, agent))

    # Separate agents are evaluated independently; do not merge their capabilities.
    for key in ("agents", "agent", "subagents"):
        nested = data.get(key)
        entries: list[tuple[str, Any]] = []
        if isinstance(nested, dict):
            entries = [(str(k), v) for k, v in nested.items()]
        elif isinstance(nested, list):
            entries = [(str(v.get("name") or i), v) for i, v in enumerate(nested) if isinstance(v, dict)]
        for name, cfg in entries:
            if isinstance(cfg, dict) and any(k in cfg for k in ("tools", "allowedTools", "allowed_tools", "mcpServers", "mcp_servers", "mcp")):
                findings.extend(_audit_one(cfg, rel, raw, name, True))

    projects = data.get("projects")
    if isinstance(projects, dict):
        for name, cfg in projects.items():
            if isinstance(cfg, dict) and _servers(cfg):
                findings.extend(_audit_one(cfg, rel, raw, str(name), False))
    return findings


def append_trifecta_findings(result: Any, root: Path) -> None:
    from remmap.scanners.mcp import is_mcp_file

    for path in iter_files(root):
        if path.suffix.lower() not in (".json", ".toml", ".md"):
            continue
        agent = is_agent_config(path)
        if path.suffix.lower() == ".md" and not agent:
            continue
        # Test fixtures are not deployed agent configurations.
        try:
            rel_parts = [p.lower() for p in (path.relative_to(root).parts[:-1] if root.is_dir() else ())]
        except ValueError:
            rel_parts = []
        if any(p in ("tests", "test", "__tests__", "fixtures", "testdata") for p in rel_parts):
            continue
        text = safe_read_text(path)
        if not text:
            continue
        if not agent:
            if root.is_dir() and not is_mcp_file(path, text):
                continue
        data = _load(path, text)
        if data is None:
            if path.suffix.lower() == ".toml":
                from remmap.scanners.mcp import _parse_mcp_toml

                data = _parse_mcp_toml(text)
            if data is None:
                continue
        rel = rel_target(path, root)
        result.findings.extend(audit_trifecta(data, rel, text, agent))
