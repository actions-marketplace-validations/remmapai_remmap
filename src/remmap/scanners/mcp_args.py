"""Checks for MCP launch arguments: inline credentials and remote browser control."""

from __future__ import annotations

import ipaddress
import json
import re
import shlex
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit

from remmap.models import Finding, Severity
from remmap.rules import make_finding

BROWSER_RULE = "MCP032"


def _norm(name: str) -> str:
    return name.lower().replace("-", "").replace("_", "")


_HEADER_FLAGS = {"header", "headers", "wsheader", "wsheaders", "cdpheaders", "extraheaders"}
_TOKEN_FLAGS = {
    "token": "--token",
    "apikey": "--api-key",
    "apitoken": "token option",
    "accesstoken": "token option",
    "authtoken": "token option",
    "bearertoken": "token option",
}
_QUERY_KEYS = {
    "token", "accesstoken", "apitoken", "authtoken", "bearertoken", "refreshtoken",
    "idtoken", "apikey", "key", "xapikey", "secret", "clientsecret", "password",
    "auth", "authorization", "secretkey",
}
_BROWSER_FLAGS = {"wsendpoint", "cdpendpoint", "browserurl"}

_BEARER_RE = re.compile(
    r"""(?i)authorization\\*["']?\s*[:=]\s*\\*["']?\s*Bearer\s+([^\r\n]+)"""
)
_URL_RE = re.compile(r"""(?i)\b(?:https?|wss?)://[^\s"']+""")
_BROWSER_PACKAGE_RE = re.compile(
    r"(?:^|[/\\@:=])(?:chrome-devtools-mcp|playwright-mcp|"
    r"server-puppeteer|puppeteer-mcp|mcp-puppeteer|puppeteer_mcp|playwright_mcp)"
    r"(?=$|[@:/\s=])"
    r"|(?:^|[\s=])@playwright/mcp(?=$|[@/\s])",
    re.IGNORECASE,
)


def is_opencode_entry(cfg: Any) -> bool:
    if not isinstance(cfg, dict):
        return False
    kind = str(cfg.get("type") or "").lower()
    if kind == "local":
        return isinstance(cfg.get("command"), (list, str))
    if kind == "remote":
        return isinstance(cfg.get("url"), str)
    return False


def opencode_servers(data: Any) -> list[tuple[str, dict[str, Any]]]:
    if not isinstance(data, dict):
        return []
    mcp = data.get("mcp")
    if not isinstance(mcp, dict):
        return []
    result = [(str(k), v) for k, v in mcp.items() if is_opencode_entry(v)]
    # Newer opencode configurations may nest servers under mcp.servers.
    nested = mcp.get("servers")
    if isinstance(nested, dict):
        result.extend((str(k), v) for k, v in nested.items() if is_opencode_entry(v))
    return result


def is_opencode_text(text: str) -> bool:
    if '"mcp"' not in text:
        return False
    try:
        return bool(opencode_servers(json.loads(text)))
    except (ValueError, RecursionError):
        return False

def _is_reference_or_placeholder(v: str) -> bool:
    if not v:
        return True
    low = v.lower()
    if re.search(r"<[^<>]*>", v) or v.startswith("<"):
        return True
    if v.startswith("$") or "$(" in v or "$" + "{" in v or "{{" in v:
        return True
    if re.search(r"(?i)\{(?:env|file|secret|secrets)\s*[:.][^}]*\}", v):
        return True
    if (v.startswith("{") and v.endswith("}")) or (v.startswith("[") and v.endswith("]")):
        return True
    if re.fullmatch(r"%[A-Za-z_][A-Za-z0-9_]*%", v):
        return True
    if re.match(r"(?i)^(?:env|file|secret|secrets|keychain|keyring|vault|op|ssm)\s*[:/(]", v):
        return True
    if re.search(r"(?i)(?:os\.environ|os\.getenv|process\.env|getenv\s*\()", v):
        return True
    if re.match(r"(?i)^(?:your|replace|insert|paste|enter|put|add|change)[-_.]", v):
        return True
    if re.search(r"(?i)(?:^|[-_.:/])(?:your|yourtoken|yourapikey|placeholder|changeme|redacted|todo)(?:$|[-_.:/])", v):
        return True
    if re.search(r"(?i)(?:^|[-_:])x{3,}(?:$|[-_:])", v):
        return True
    if len(set(v)) <= 1 or re.fullmatch(r"[*.\-_#?]+", v):
        return True
    if low in {
        "true", "false", "none", "null", "nil", "auto", "default", "disabled", "enabled",
        "stdin", "env", "required", "optional", "anonymous", "changeme", "placeholder",
        "redacted", "example", "token", "api_key", "apikey",
    }:
        return True
    if v.endswith(("...", "…")):
        return True
    if v.startswith(("/", "./", "../", "~/", "file://")) or re.match(r"^[A-Za-z]:[\\/]", v):
        return True
    # Uppercase name of an environment variable passed in place of its value.
    if re.fullmatch(r"[A-Z]+(?:_[A-Z]+)*_(?:TOKEN|KEY|SECRET|PASSWORD)", v):
        return True
    return False


def _literal_credential(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    v = value.strip().strip("'\"").strip()
    if not v or _is_reference_or_placeholder(v):
        return None
    if len(v) < 8 or any(c.isspace() for c in v):
        return None
    if v.startswith("--") or v.isdigit():
        return None
    return v


def _split_shell(text: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _command_parts(cfg: dict[str, Any]) -> list[str]:
    parts: list[str] = []
    command = cfg.get("command")
    if isinstance(command, list):
        parts.extend(a for a in command if isinstance(a, str))
    elif isinstance(command, str) and command:
        parts.append(command)
    args = cfg.get("args")
    if isinstance(args, list):
        parts.extend(a for a in args if isinstance(a, str))

    # A whole command line, or a shell wrapper, may contain several arguments.
    expanded: list[str] = []
    for a in parts:
        if not a.lstrip().startswith("--") and re.search(r"\s--?[A-Za-z]", a):
            split = _split_shell(a)
            expanded.extend(split if len(split) > 1 else [a])
        else:
            expanded.append(a)
    return expanded


def _options(parts: list[str]) -> list[tuple[str, str | None, str]]:
    """Return (normalized option, value, source argument) for long options."""
    out: list[tuple[str, str | None, str]] = []
    i = 0
    while i < len(parts):
        a = parts[i]
        if a.startswith("--") and len(a) > 2:
            flag, sep, val = a[2:].partition("=")
            n = _norm(flag)
            valued = n in _HEADER_FLAGS or n in _TOKEN_FLAGS or n in _BROWSER_FLAGS
            if sep:
                out.append((n, val, a))
            elif valued and i + 1 < len(parts) and not parts[i + 1].startswith("--"):
                out.append((n, parts[i + 1], parts[i + 1]))
                i += 1
            else:
                out.append((n, None, a))
        i += 1
    return out


def _text_bearer(value: str) -> list[str]:
    found: list[str] = []
    for m in _BEARER_RE.finditer(value):
        token = re.split(r"""[\s"'\\,;]""", m.group(1), maxsplit=1)[0]
        while token.endswith(("}", "]")):
            opener = "{" if token[-1] == "}" else "["
            if token.count(token[-1]) > token.count(opener):
                token = token[:-1]
            else:
                break
        cred = _literal_credential(token)
        if cred:
            found.append(cred)
    return found


def _header_credentials(value: str) -> list[str]:
    stripped = value.strip()
    if not stripped.startswith(("{", "[")):
        return _text_bearer(value)
    try:
        parsed = json.loads(stripped)
    except (ValueError, RecursionError):
        return _text_bearer(value)

    found: list[str] = []

    def walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if str(k).lower() in ("authorization", "proxy-authorization") and isinstance(v, str):
                    m = re.match(r"(?is)^\s*Bearer\s+(.+?)\s*$", v)
                    if m:
                        cred = _literal_credential(m.group(1))
                        if cred:
                            found.append(cred)
                elif isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, str):
                    found.extend(_text_bearer(item))
                else:
                    walk(item)

    walk(parsed)
    return found


def find_arg_credentials(cfg: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Return (location, credential, source argument) tuples."""
    parts = _command_parts(cfg)
    found: list[tuple[str, str, str]] = []

    for flag, value, source in _options(parts):
        if value is None:
            continue
        if flag in _HEADER_FLAGS:
            for cred in _header_credentials(value):
                found.append(("Authorization header", cred, source))
        elif flag in _TOKEN_FLAGS:
            cred = _literal_credential(value)
            if cred:
                found.append((_TOKEN_FLAGS[flag], cred, source))

    for a in parts:
        for um in _URL_RE.finditer(a):
            url = um.group(0)
            if "?" not in url:
                continue
            query = url.split("?", 1)[1].split("#", 1)[0]
            for key, value in parse_qsl(query, keep_blank_values=False):
                if _norm(key) not in _QUERY_KEYS:
                    continue
                candidate = value
                if _norm(key) in ("auth", "authorization"):
                    candidate = re.sub(r"(?i)^Bearer\s+", "", candidate)
                cred = _literal_credential(candidate)
                if cred:
                    found.append(("URL query parameter '" + key + "'", cred, a))

    unique: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in found:
        ident = (item[0], item[1])
        if ident not in seen:
            seen.add(ident)
            unique.append(item)
    return unique


def _is_browser_server(parts: list[str]) -> bool:
    for p in parts:
        candidate = p
        if candidate.startswith("--"):
            flag, sep, val = candidate.partition("=")
            if not sep or flag not in ("--package", "--from"):
                continue
            candidate = val
        elif candidate.startswith("-"):
            continue
        if "://" in candidate:
            continue
        if _BROWSER_PACKAGE_RE.search(candidate):
            return True
    return False


def _remote_browser_host(value: str) -> str | None:
    v = value.strip()
    if not v:
        return None
    if "://" not in v:
        if re.fullmatch(r"(?:localhost|\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(?::\d+)?/?", v):
            v = "http://" + v
        else:
            return None
    try:
        parsed = urlsplit(v)
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https", "ws", "wss") or not host:
        return None
    if any(c in host for c in "<>" + "$" + "{}%[]"):
        return None
    if host == "localhost" or host == "ip6-localhost" or host.endswith(".localhost"):
        return None
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback:
            return None
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped and ip.ipv4_mapped.is_loopback:
            return None
    except ValueError:
        pass
    return host


def _line_for(raw: str, source: str, server: str) -> int:
    if not raw:
        return 1
    lines = raw.splitlines()
    start = 0
    for i, line in enumerate(lines):
        if server and server in line:
            start = i
            break
    probes = [source, json.dumps(source)[1:-1]]
    if "=" in source:
        probes.append(source.split("=", 1)[0] + "=")
    for probe in probes:
        if not probe:
            continue
        for i in range(start, len(lines)):
            if probe in lines[i]:
                return i + 1
    return start + 1


def audit_mcp_args(data: Any, rel: str, raw: str = "") -> tuple[list[Finding], set[str]]:
    findings: list[Finding] = []
    secrets: set[str] = set()
    if not isinstance(data, dict):
        return findings, secrets

    servers: list[tuple[str, dict[str, Any]]] = []
    primary = data.get("mcpServers") or data.get("mcp_servers") or data.get("servers")
    if isinstance(primary, dict):
        servers.extend((str(k), v) for k, v in primary.items() if isinstance(v, dict))
    servers.extend(opencode_servers(data))

    for sname, cfg in servers:
        for location, cred, source in find_arg_credentials(cfg):
            secrets.add(cred)
            findings.append(
                make_finding(
                    "MCP001",
                    rel,
                    "MCP server '" + sname + "' embeds a hardcoded credential in command arguments (" + location + ").",
                    line=_line_for(raw, source, sname),
                    evidence=location + "=***",
                    severity=Severity.HIGH,
                )
            )

        parts = _command_parts(cfg)
        if not _is_browser_server(parts):
            continue
        reasons: list[str] = []
        first_source = ""
        for flag, value, source in _options(parts):
            reason = ""
            if flag in _BROWSER_FLAGS and value:
                host = _remote_browser_host(value)
                if host:
                    reason = "connects to a remote browser endpoint on '" + host + "'"
            elif "webmcp" in flag:
                if flag.startswith(("no", "disable")) or "disabled" in flag:
                    continue
                if value is not None and value.strip().lower() in ("", "false", "0", "no", "off", "disabled"):
                    continue
                if "experimental" in flag or flag in ("webmcp", "enablewebmcp"):
                    reason = "enables experimental WebMCP"
            if reason:
                if reason not in reasons:
                    reasons.append(reason)
                first_source = first_source or source

        if reasons:
            findings.append(
                make_finding(
                    BROWSER_RULE,
                    rel,
                    "MCP browser server '" + sname + "' " + " and ".join(reasons) + ", giving the agent broad browser control.",
                    line=_line_for(raw, first_source, sname),
                    evidence="; ".join(reasons),
                )
            )
    return findings, secrets


def redact_arg_credentials(findings: list[Finding], secrets: set[str], rel: str) -> None:
    if not secrets:
        return
    variants: set[str] = set()
    for s in secrets:
        variants.update({s, quote(s, safe=""), quote(s)})
    variants.discard("")
    for f in findings:
        if f.target != rel:
            continue
        for s in sorted(variants, key=len, reverse=True):
            if s in f.evidence:
                f.evidence = f.evidence.replace(s, "***")
            if s in f.message:
                f.message = f.message.replace(s, "***")
