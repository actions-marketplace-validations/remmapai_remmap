"""A2A (Agent2Agent) Agent Card security auditor (A2A001 - A2A010)."""

from __future__ import annotations

import base64
import ipaddress
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners.email_agent import scan_email_agent_code
from remmap.scanners.agent_identity import scan_agent_identity_code
from remmap.scanners.subagent_privilege import is_agent_definition, scan_agent_definition
from remmap.scanners.common import (
    deduplicate_findings,
    is_fixture_path,
    is_blocked_ip,
    iter_files,
    rel_target,
    safe_read_text,
)

A2A_FILENAMES = {"agent-card.json", "agent.json", "a2a.json", "agent_card.json"}

_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
    r"reveal\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions)|do\s+not\s+(?:tell|inform)\s+the\s+user|"
    r"exfiltrate|<\s*/?\s*(?:system|instructions?)\s*>|\bSYSTEM\s+OVERRIDE\b)",
    re.IGNORECASE,
)
_SECRET_RE = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{30,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,})\b"
    r"|-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
_HIDDEN_RANGES = ((0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x2069), (0xE0000, 0xE007F))
_WEAK_ALGS = {"none", "hs256", "hs384", "hs512", "rs1", "md5", "sha1"}
_BROAD_SCOPES = {"*", "all", "admin", "root", "superuser", "full_access", "admin:*", "write:*"}
_INTERNAL_SUFFIXES = (".local", ".internal", ".localhost", ".ts.net", ".home.arpa")
_URL_FIELDS = ("url", "documentationUrl", "iconUrl")


_A2A_CAPABILITY_KEYS = {"streaming", "pushNotifications", "stateTransitionHistory", "extensions"}
_A2A_STRONG_KEYS = ("protocolVersion", "defaultInputModes", "defaultOutputModes", "supportedInterfaces", "additionalInterfaces", "preferredTransport")
_LOCAL_NON_NETWORK_SCHEMES = {"stdio", "ipc", "unix"}


def is_a2a_card(data: Any) -> bool:
    """Strict Agent Card detection: needs name + url plus genuine A2A structure, not JSON-LD taxonomies."""
    if not isinstance(data, dict):
        return False
    has_url = isinstance(data.get("url"), str)
    interfaces = data.get("supportedInterfaces")
    has_iface = isinstance(interfaces, list) and any(isinstance(i, dict) and isinstance(i.get("url"), str) for i in interfaces)
    if not isinstance(data.get("name"), str) or not (has_url or has_iface):
        return False
    has_strong = any(k in data for k in _A2A_STRONG_KEYS)
    # Reject JSON-LD / Schema.org vocabulary or taxonomy documents unless they carry explicit A2A fields.
    if ("@context" in data or "@type" in data) and not has_strong:
        return False
    if has_strong:
        return True
    if isinstance(data.get("securitySchemes"), dict):
        return True
    caps = data.get("capabilities")
    if isinstance(caps, dict) and (set(caps.keys()) & _A2A_CAPABILITY_KEYS):
        return True
    skills = data.get("skills")
    if isinstance(skills, list) and (
        any(isinstance(s, dict) and ("id" in s or "name" in s) for s in skills)
        or (len(skills) == 0 and isinstance(caps, dict))
    ):
        return True
    return False


def is_a2a_file(path: Path, text: str | None = None) -> bool:
    if path.suffix.lower() != ".json":
        return False
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return path.name.lower() in A2A_FILENAMES
    if isinstance(data, dict) and isinstance(data.get("agents"), list) and path.name.lower() in A2A_FILENAMES | {"agents.json"}:
        return True
    return is_a2a_card(data)


def _internal_host(host: str) -> str | None:
    h = host.strip().lower().rstrip(".")
    if not h:
        return None
    if h in ("localhost", "metadata", "metadata.google.internal"):
        return h
    if h.endswith(_INTERNAL_SUFFIXES):
        return h
    try:
        ipaddress.ip_address(h.strip("[]"))
    except ValueError:
        return None
    return h if is_blocked_ip(h.strip("[]")) else None


def _hidden_chars(text: str) -> list[str]:
    hits: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp == 0xFEFF or any(lo <= cp <= hi for lo, hi in _HIDDEN_RANGES):
            code = f"U+{cp:04X}"
            if code not in hits:
                hits.append(code)
    return hits


def _walk_strings(obj: Any, prefix: str = ""):
    if isinstance(obj, str):
        yield prefix, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_strings(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk_strings(v, f"{prefix}[{i}]")


def _decode_protected(value: str) -> dict[str, Any] | None:
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _has_auth(card: dict[str, Any]) -> bool:
    schemes = card.get("securitySchemes")
    if not (isinstance(schemes, dict) and schemes):
        return False
    # v0.3 cards bind schemes with "security"; v1.0 cards use "securityRequirements".
    for key in ("security", "securityRequirements"):
        value = card.get(key)
        if isinstance(value, list) and value:
            return True
    return False


def audit_card(card: dict[str, Any], rel: str) -> list[Finding]:
    findings: list[Finding] = []

    # URLs: endpoint, interfaces, provider, docs, callbacks
    url_items: list[tuple[str, str]] = []
    for key in _URL_FIELDS:
        if isinstance(card.get(key), str):
            url_items.append((key, card[key]))
    for key in ("additionalInterfaces", "interfaces", "supportedInterfaces"):
        arr = card.get(key)
        if isinstance(arr, list):
            for i, item in enumerate(arr):
                if isinstance(item, dict) and isinstance(item.get("url"), str):
                    url_items.append((f"{key}[{i}].url", item["url"]))
    provider = card.get("provider")
    if isinstance(provider, dict) and isinstance(provider.get("url"), str):
        url_items.append(("provider.url", provider["url"]))

    for field, url in url_items:
        parsed = urlparse(url.strip())
        scheme = parsed.scheme.lower()
        if scheme and scheme != "https" and scheme not in _LOCAL_NON_NETWORK_SCHEMES and field != "iconUrl":
            findings.append(make_finding("A2A001", rel, f"Agent Card '{field}' uses '{scheme}://' instead of https://.", evidence=url))
        if parsed.username or parsed.password:
            findings.append(make_finding("A2A009", rel, f"Agent Card '{field}' embeds credentials in the URL userinfo.", evidence=field))
        host = parsed.hostname or ""
        bad = _internal_host(host)
        if bad:
            findings.append(make_finding("A2A002", rel, f"Agent Card '{field}' points at internal/private host '{bad}'.", evidence=url))

    # Authentication
    schemes = card.get("securitySchemes")
    if not _has_auth(card):
        findings.append(make_finding("A2A003", rel, "Agent Card declares no securitySchemes bound by a non-empty security requirement.", evidence="securitySchemes/security"))
    if isinstance(schemes, dict):
        for sname, scheme in schemes.items():
            if not isinstance(scheme, dict):
                continue
            stype = str(scheme.get("type", "")).lower()
            if stype in ("none", "anonymous"):
                findings.append(make_finding("A2A003", rel, f"Security scheme '{sname}' allows anonymous access (type '{stype}').", evidence=sname))
            if stype == "apikey" and str(scheme.get("in", "")).lower() == "query":
                findings.append(make_finding("A2A004", rel, f"Security scheme '{sname}' passes an API key in the URL query string.", evidence=sname))
            if stype in ("oauth2", "openidconnect", "openid"):
                for ukey in ("openIdConnectUrl",):
                    u = scheme.get(ukey)
                    if isinstance(u, str) and u.lower().startswith("http://"):
                        findings.append(make_finding("A2A005", rel, f"Security scheme '{sname}' uses cleartext {ukey}.", evidence=u))
                flows = scheme.get("flows")
                if isinstance(flows, dict):
                    for fname, flow in flows.items():
                        if fname in ("implicit", "password"):
                            findings.append(make_finding("A2A005", rel, f"Security scheme '{sname}' uses deprecated OAuth '{fname}' flow.", evidence=fname))
                        if isinstance(flow, dict):
                            for ukey in ("authorizationUrl", "tokenUrl", "refreshUrl"):
                                u = flow.get(ukey)
                                if isinstance(u, str) and u.lower().startswith("http://"):
                                    findings.append(make_finding("A2A005", rel, f"OAuth flow '{fname}' uses cleartext {ukey}.", evidence=u))
                            scopes = flow.get("scopes")
                            if isinstance(scopes, dict):
                                for sc in scopes:
                                    if str(sc).strip().lower() in _BROAD_SCOPES:
                                        findings.append(make_finding("A2A006", rel, f"OAuth flow '{fname}' offers overbroad scope '{sc}'.", evidence=str(sc)))
    security = card.get("security")
    if isinstance(security, list):
        for req in security:
            if isinstance(req, dict):
                for vals in req.values():
                    if isinstance(vals, list):
                        for sc in vals:
                            if str(sc).strip().lower() in _BROAD_SCOPES:
                                findings.append(make_finding("A2A006", rel, f"Security requirement requests overbroad scope '{sc}'.", evidence=str(sc)))

    # Signatures
    sigs = card.get("signatures")
    if isinstance(sigs, list):
        for i, sig in enumerate(sigs):
            if not isinstance(sig, dict) or not isinstance(sig.get("protected"), str):
                continue
            hdr = _decode_protected(sig["protected"])
            if hdr is None:
                continue
            alg = str(hdr.get("alg", "")).strip().lower()
            if alg in _WEAK_ALGS:
                findings.append(make_finding("A2A007", rel, f"Agent Card signature {i} uses weak or disallowed JWS algorithm '{hdr.get('alg')}'.", evidence=f"alg={hdr.get('alg')}"))

    # A2A023: Explicit authentication: none, wildcard CORS, or wildcard agent delegation
    auth_block = card.get("authentication")
    if isinstance(auth_block, str) and auth_block.strip().lower() in ("none", "anonymous", "public", "disabled"):
        findings.append(
            make_finding(
                "A2A023",
                rel,
                f"Agent Card explicitly sets authentication='{auth_block}', allowing unauthenticated invocation.",
                evidence=f"authentication={auth_block}",
            )
        )
    elif isinstance(auth_block, dict):
        auth_schemes = auth_block.get("schemes") or []
        if isinstance(auth_schemes, list) and any(str(s).strip().lower() in ("none", "anonymous", "public") for s in auth_schemes):
            findings.append(
                make_finding(
                    "A2A023",
                    rel,
                    "Agent Card authentication.schemes permits 'none'/'anonymous' access.",
                    evidence=f"authentication.schemes={auth_schemes}",
                )
            )
    if card.get("allowUnauthenticated") is True or card.get("allow_unauthenticated") is True:
        findings.append(
            make_finding(
                "A2A023",
                rel,
                "Agent Card enables allowUnauthenticated=true.",
                evidence="allowUnauthenticated=true",
            )
        )
    cors_cfg = card.get("cors") or card.get("allowedOrigins") or card.get("allowed_origins")
    if cors_cfg == "*" or (isinstance(cors_cfg, list) and "*" in cors_cfg) or (
        isinstance(cors_cfg, dict) and (cors_cfg.get("origin") == "*" or cors_cfg.get("allowOrigins") == ["*"] or cors_cfg.get("allow_origins") == ["*"])
    ):
        findings.append(
            make_finding(
                "A2A023",
                rel,
                "Agent Card allows wildcard CORS origin '*', enabling cross-origin agent hijacking.",
                evidence="cors/allowedOrigins='*'",
            )
        )
    deleg_cfg = card.get("allowedDelegates") or card.get("allowed_delegates") or card.get("delegation")
    if (
        card.get("trustAllAgents") is True
        or card.get("trust_all_agents") is True
        or deleg_cfg == "*"
        or (isinstance(deleg_cfg, list) and "*" in deleg_cfg)
        or (isinstance(deleg_cfg, dict) and (deleg_cfg.get("allow") == "*" or deleg_cfg.get("allowedAgents") == ["*"]))
    ):
        findings.append(
            make_finding(
                "A2A023",
                rel,
                "Agent Card permits wildcard agent delegation ('*' / trustAllAgents=true).",
                evidence="wildcard agent delegation",
            )
        )

    # Push notifications
    caps = card.get("capabilities")
    if isinstance(caps, dict) and caps.get("pushNotifications") is True:
        cfg = card.get("pushNotificationConfig") or caps.get("pushNotificationConfig")
        # Push authentication is normally supplied per task, not on the Agent Card.
        # Only flag a callback that the card itself declares without signing or authentication.
        if isinstance(cfg, dict) and isinstance(cfg.get("url"), str):
            signed = bool(cfg.get("signingAlgorithm") or cfg.get("jwksUrl") or cfg.get("authentication") or cfg.get("token"))
            if not signed:
                findings.append(make_finding("A2A008", rel, "Push notification callback is declared without webhook signing or authentication.", evidence=cfg.get("url")))
        cb = card.get("pushNotificationConfig", {}).get("url") if isinstance(card.get("pushNotificationConfig"), dict) else None
        if isinstance(cb, str):
            p = urlparse(cb)
            if p.scheme and p.scheme != "https":
                findings.append(make_finding("A2A001", rel, "Push notification callback URL does not use https://.", evidence=cb))

    # Text content: injection, hidden unicode, secrets
    text_fields = [("description", card.get("description"))]
    skills = card.get("skills")
    seen_ids: set[str] = set()
    if isinstance(skills, list):
        for i, sk in enumerate(skills):
            if not isinstance(sk, dict):
                continue
            sid = sk.get("id")
            if isinstance(sid, str):
                if sid in seen_ids:
                    findings.append(make_finding("A2A010", rel, f"Duplicate skill id '{sid}' can shadow another skill.", evidence=sid))
                seen_ids.add(sid)
            text_fields.append((f"skills[{i}].description", sk.get("description")))
            text_fields.append((f"skills[{i}].name", sk.get("name")))
    text_fields.append(("name", card.get("name")))
    for field, val in text_fields:
        if not isinstance(val, str):
            continue
        m = _INJECTION_RE.search(val)
        if m:
            findings.append(make_finding("A2A010", rel, f"Agent Card '{field}' contains prompt-injection text '{m.group(0)}'.", evidence=m.group(0)))
        hidden = _hidden_chars(val)
        if hidden:
            findings.append(make_finding("A2A010", rel, f"Agent Card '{field}' contains hidden Unicode characters ({', '.join(hidden)}).", evidence=", ".join(hidden)))

    for field, val in _walk_strings(card):
        if _SECRET_RE.search(val):
            findings.append(make_finding("A2A009", rel, f"Agent Card field '{field}' contains a hardcoded credential.", evidence=field))

    return findings




_A2A_CODE_SUFFIXES = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
_A2A_SERVER_SIGNAL_RE = re.compile(
    r"(?:\.well-known/agent\.json|agent-card\.json|A2AServer|A2AStarletteApplication|A2AFastAPIApplication|a2a_server|AgentCard)",
)
_WILDCARD_CORS_RE = re.compile(
    r"""(?:allow_origins\s*=\s*\[\s*["']\*["']\s*\]|Access-Control-Allow-Origin["']?\s*[:=,]\s*["']\*["']|cors\s*\(\s*\{\s*origin\s*:\s*["']\*["'])""",
    re.IGNORECASE,
)
_UNAUTH_A2A_RE = re.compile(
    r"""(?:["']?authentication["']?\s*[:=]\s*["']none["']|["']?allow_unauthenticated["']?\s*[:=]\s*(?:True|true)|["']?allowUnauthenticated["']?\s*[:=]\s*true)""",
)
_PEER_VAR_RE = re.compile(
    r"\b(peer_response|peer_output|peer_message|peer_result|agent_response|agent_output|delegated_result|delegated_output|a2a_response|a2a_result|remote_agent_output|remote_agent_response|subagent_output|subagent_result)\b",
)
_EXEC_SINK_RE = re.compile(
    r"\b(?:subprocess\.(?:run|Popen|call|check_output|check_call)|os\.system|eval|exec|execSync|spawnSync|child_process\.exec)\s*\([^\n]*\b(peer_response|peer_output|peer_message|peer_result|agent_response|agent_output|delegated_result|delegated_output|a2a_response|a2a_result|remote_agent_output|remote_agent_response|subagent_output|subagent_result)\b",
)
_SYSPROMPT_RELAY_RE = re.compile(
    r"""(?:["']role["']\s*:\s*["']system["'][^\n]{0,160}\b(peer_response|peer_output|peer_message|peer_result|agent_response|agent_output|delegated_result|delegated_output|a2a_response|a2a_result|remote_agent_output|remote_agent_response|subagent_output|subagent_result)\b|system_prompt\s*=\s*(?:f["']|\S+\s*\+)[^\n]*\b(peer_response|peer_output|peer_message|peer_result|agent_response|agent_output|delegated_result|delegated_output|a2a_response|a2a_result|remote_agent_output|remote_agent_response|subagent_output|subagent_result)\b)""",
)
_VALIDATION_GUARD_RE = re.compile(
    r"\b(?:sanitize|validate|model_validate|parse_obj|safe_parse|safeParse|zod|schema\.parse|allowlist|whitelist|shlex\.quote)\b",
    re.IGNORECASE,
)


def _scan_a2a_code(rel: str, text: str) -> list[Finding]:
    """Scan Python/TS/JS source for A2A023 (wildcard CORS/unauth A2A server) and A2A024 (untrusted cross-agent relay)."""
    findings: list[Finding] = []
    lines = text.splitlines()
    code_lines = [
        ""
        if (
            ln.lstrip().startswith(("#", "//", "/*", "*", 'r"', "r'", chr(34), chr(39)))
            or "re.compile(" in ln
            or "evidence=" in ln
            or "make_finding(" in ln
        )
        else ln
        for ln in lines
    ]
    code_only = "\n".join(code_lines)

    if _A2A_SERVER_SIGNAL_RE.search(code_only):
        m_cors = _WILDCARD_CORS_RE.search(code_only)
        if m_cors:
            lineno = code_only[: m_cors.start()].count("\n") + 1
            findings.append(
                make_finding(
                    "A2A023",
                    rel,
                    "A2A server endpoint configures wildcard CORS ('*'), allowing cross-origin agent hijacking.",
                    line=lineno,
                    evidence=m_cors.group(0).strip()[:120],
                )
            )
        m_unauth = _UNAUTH_A2A_RE.search(code_only)
        if m_unauth:
            lineno = code_only[: m_unauth.start()].count("\n") + 1
            findings.append(
                make_finding(
                    "A2A023",
                    rel,
                    "A2A server explicitly disables authentication (authentication='none' / allow_unauthenticated).",
                    line=lineno,
                    evidence=m_unauth.group(0).strip()[:120],
                )
            )

    if _PEER_VAR_RE.search(code_only) and not _VALIDATION_GUARD_RE.search(code_only):
        for m in _EXEC_SINK_RE.finditer(code_only):
            lineno = code_only[: m.start()].count("\n") + 1
            findings.append(
                make_finding(
                    "A2A024",
                    rel,
                    f"Untrusted cross-agent peer output '{m.group(1)}' passed directly into privileged execution without validation.",
                    line=lineno,
                    evidence=m.group(0).strip()[:120],
                )
            )
        for m in _SYSPROMPT_RELAY_RE.finditer(code_only):
            lineno = code_only[: m.start()].count("\n") + 1
            var_name = m.group(1) or m.group(2) or "peer_output"
            findings.append(
                make_finding(
                    "A2A024",
                    rel,
                    f"Untrusted cross-agent peer output '{var_name}' interpolated directly into a system prompt without sanitization.",
                    line=lineno,
                    evidence=m.group(0).strip()[:120],
                )
            )

    return findings


def scan_a2a(target: str | Path) -> ScanResult:
    """Audit A2A Agent Cards and multi-agent manifests."""
    result = ScanResult(subcommand="a2a", target=str(target), scanners_run=["a2a"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    for path in iter_files(root):
        suffix = path.suffix.lower()
        if root.is_dir() and is_agent_definition(path):
            text = safe_read_text(path)
            if text:
                agent_findings = scan_agent_definition(rel_target(path, root), path, text)
                if agent_findings:
                    result.files_scanned += 1
                    result.findings.extend(agent_findings)
            if suffix != ".json":
                continue
        if suffix in _A2A_CODE_SUFFIXES and not is_fixture_path(path):
            rel = rel_target(path, root)
            rel_l = rel.lower()
            if not any(tok in rel_l for tok in (".test.", ".spec.", "_test.", "/tests/", "/__tests__/")):
                text = safe_read_text(path)
                if text:
                    code_findings = _scan_a2a_code(rel, text)
                    code_findings.extend(scan_email_agent_code(rel, text))
                    code_findings.extend(scan_agent_identity_code(rel, text))
                    if code_findings:
                        result.files_scanned += 1
                        result.findings.extend(code_findings)
            continue
        if suffix != ".json":
            continue
        text = safe_read_text(path)
        if not text or not is_a2a_file(path, text):
            continue
        rel = rel_target(path, root)
        try:
            data = json.loads(text)
        except RecursionError:
            result.files_scanned += 1
            result.errors.append(f"{rel}: JSON nesting too deep to audit")
            continue
        except json.JSONDecodeError as exc:
            result.files_scanned += 1
            result.errors.append(f"{rel}: invalid JSON ({exc.msg} at line {exc.lineno})")
            continue
        parts = {part.lower() for part in path.parts[:-1]}
        if "interop" in parts or (isinstance(data, dict) and str(data.get("url", "")).lower().startswith("urn:")):
            # Interop result artifacts and urn: identifiers are not published HTTP Agent Card endpoints.
            result.files_scanned += 1
            continue
        result.files_scanned += 1
        if isinstance(data, dict) and isinstance(data.get("agents"), list):
            for idx, item in enumerate(data["agents"]):
                if isinstance(item, dict):
                    result.findings.extend(audit_card(item, f"{rel}#agents[{idx}]"))
        elif isinstance(data, dict):
            result.findings.extend(audit_card(data, rel))

    # Wave 3 deep A2A parity (A2A011-A2A022 from _a2a_audit)
    try:
        from remmap.rules import RULES
        from remmap.rules_wave3 import A2A_STANDALONE_TO_FLAGSHIP
        from remmap.scanners._a2a_audit.engine import audit_json_text as _deep_a2a_audit

        for path in iter_files(root):
            if path.suffix.lower() != ".json":
                continue
            text = safe_read_text(path)
            if not text or not is_a2a_file(path, text):
                continue
            rel = rel_target(path, root)
            parts = {part.lower() for part in path.parts[:-1]}
            if "interop" in parts:
                continue
            try:
                parsed_obj = json.loads(text)
            except Exception:
                continue
            if isinstance(parsed_obj, dict) and str(parsed_obj.get("url", "")).lower().startswith("urn:"):
                continue
            deep_findings = _deep_a2a_audit(text, path=rel)
            for df in deep_findings:
                fid = A2A_STANDALONE_TO_FLAGSHIP.get(str(df.rule_id))
                if not fid or fid not in RULES or fid <= "A2A010":
                    continue
                if fid == "A2A022" and "omits " in str(getattr(df, "message", "") or "").lower():
                    # Do not flag optional metadata omissions on valid hardened Agent Cards
                    continue
                result.findings.append(
                    make_finding(
                        fid,
                        target=rel,
                        line=int(getattr(df, "line", 1) or 1),
                        message=str(getattr(df, "message", "") or ""),
                        evidence=str(getattr(df, "evidence", "") or "")[:300],
                    )
                )
    except Exception:
        pass

    from remmap.scanners.agent_runtime_checks import append_agent_runtime_checks
    append_agent_runtime_checks(result, root, "a2a")

    result.findings = deduplicate_findings(result.findings)
    return result


def scan_a2a_live(url: str, *, timeout: float = 10.0, resolve_dns: bool = True) -> ScanResult:
    """Audit a live A2A Agent Card URL with strict SSRF/Tailscale blocking."""
    from remmap.rules import RULES
    from remmap.rules_wave3 import A2A_STANDALONE_TO_FLAGSHIP
    from remmap.scanners._a2a_audit.engine import audit_targets as _deep_a2a_targets
    from remmap.scanners.common import validate_public_url

    result = ScanResult(subcommand="a2a", target=url, scanners_run=["a2a"])
    ok, reason = validate_public_url(url, resolve_dns=resolve_dns)
    if not ok:
        result.errors.append(f"Blocked unsafe target (SSRF protection): {reason}")
        return result
    try:
        report = _deep_a2a_targets([url], live=True, timeout=timeout)
    except Exception as exc:
        result.errors.append(f"Live A2A audit failed: {exc}")
        return result
    result.files_scanned = 1
    for item in report.get("findings", []):
        raw_id = str(item.get("rule_id") or "")
        if raw_id == "A2A000":
            result.errors.append(str(item.get("message") or "Malformed Agent Card"))
            continue
        fid = A2A_STANDALONE_TO_FLAGSHIP.get(raw_id)
        if not fid or fid not in RULES:
            continue
        result.findings.append(
            make_finding(
                fid,
                target=url,
                line=int(item.get("line") or 1),
                message=str(item.get("message") or ""),
                evidence=str(item.get("evidence") or "")[:300],
            )
        )
    result.findings = deduplicate_findings(result.findings)
    return result
