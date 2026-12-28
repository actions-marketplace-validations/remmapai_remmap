"""OpenAPI / Swagger / API Security Auditor (API001 - API008)."""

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
    iter_files,
    line_number_for_offset,
    line_snippet,
    rel_target,
    safe_read_text,
)

_URL_PARAM_RE = re.compile(r"(?:^|_)(?:url|uri|callback|webhook|redirect|endpoint|target_url|fetch_url)(?:$|_)", re.IGNORECASE)
_MUTATING_GET_RE = re.compile(r"/(?:delete|remove|destroy|drop|reset|exec|execute|shutdown|revoke)(?:/|$)", re.IGNORECASE)
_SIG_HEADER_RE = re.compile(r"(?:signature|hmac|x-hub-signature|x-webhook-signature|x-remmap-signature)", re.IGNORECASE)


_ID_PARAM_NAME_RE = re.compile(r"(?:^|_)(?:id|ids|uuid|guid)$", re.IGNORECASE)
_ID_DESC_RE = re.compile(r"\b(?:id|identifier|uuid)\b", re.IGNORECASE)


def _is_identifier_param(prm: dict, pname: str) -> bool:
    """Identifier parameters (webhook_id, a UUID subscription id) are not URLs."""
    if _ID_PARAM_NAME_RE.search(pname.strip()):
        return True
    schema = prm.get("schema") if isinstance(prm.get("schema"), dict) else {}
    fmt = str(schema.get("format") or prm.get("format") or "").lower()
    if fmt in ("uuid", "uuid4"):
        return True
    desc = str(prm.get("description") or "")
    if _ID_DESC_RE.search(desc) and not re.search(r"\burl\b|\buri\b|https?://", desc, re.IGNORECASE):
        return True
    return False


_YAML_SERVER_URL_RE = re.compile(r"(?:^|[-\s])url\s*:\s*['\"]?(http://(?!localhost|127\.0\.0\.1)[^\s'\"]+)", re.IGNORECASE)


def _yaml_servers_http_urls(text: str):
    """Yield (offset, url) for http:// URLs that are OpenAPI server URLs, not content links."""
    lines = text.splitlines(keepends=True)
    pos = 0
    in_servers = False
    servers_indent = 0
    for ln in lines:
        stripped = ln.strip()
        indent = len(ln) - len(ln.lstrip(" "))
        if re.match(r"^servers\s*:", ln):
            in_servers = True
            servers_indent = indent
            pos += len(ln)
            continue
        if in_servers and stripped and indent <= servers_indent and not stripped.startswith("-"):
            in_servers = False
        if in_servers:
            m = _YAML_SERVER_URL_RE.search(ln)
            if m:
                yield pos + m.start(1), m.group(1)
        pos += len(ln)


def _sequential_example_token(tok: str) -> bool:
    """Documentation examples such as sk-ant-12345678901234567890 or repeated characters."""
    body = re.sub(r"^(?:sk-ant-|sk-|gh[pousr]_|xox[baprs]-|AKIA|ASIA)", "", tok)
    if len(body) < 8:
        return False
    if len(set(body.lower())) <= 2:
        return True
    digits = re.sub(r"[^0-9]", "", body)
    if len(digits) >= 10 and len(digits) >= 0.8 * len(body):
        seq = "0123456789" * 4
        rev = "9876543210" * 4
        if digits in seq or digits in rev:
            return True
    return False


def _first_real_api_secret(text: str):
    from remmap.scanners.common import SECRET_PATTERNS
    best = None
    for pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            if _sequential_example_token(m.group(0)):
                continue
            if best is None or m.start() < best.start():
                best = m
            break
    return best


def is_api_file(path: Path, text: str | None = None) -> bool:
    if path.suffix.lower() not in (".json", ".yaml", ".yml"):
        return False
    name_l = path.name.lower()
    if any(k in name_l for k in ("openapi", "swagger")):
        return True
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    return bool(re.search(r'(?:"openapi"|"swagger"|^openapi\s*:|^swagger\s*:)', text, re.MULTILINE))


def _audit_openapi_json(spec: dict[str, Any], rel: str, raw_text: str) -> list[Finding]:
    findings: list[Finding] = []
    if not ("openapi" in spec or "swagger" in spec):
        return findings

    for srv in spec.get("servers") or []:
        if isinstance(srv, dict) and isinstance(srv.get("url"), str):
            u = srv["url"]
            parsed = urlparse(u)
            if parsed.scheme == "http" and (parsed.hostname or "") not in ("localhost", "127.0.0.1", "::1"):
                findings.append(make_finding("API001", rel, f"OpenAPI server uses insecure HTTP: {u}", evidence=u))
    for scheme in spec.get("schemes") or []:
        if str(scheme).lower() == "http":
            findings.append(make_finding("API001", rel, "Swagger 2.0 spec enables plaintext 'http' scheme."))

    components = spec.get("components") or {}
    schemes = components.get("securitySchemes") or spec.get("securityDefinitions") or {}
    global_sec = spec.get("security")

    if isinstance(schemes, dict):
        for sname, scfg in schemes.items():
            if not isinstance(scfg, dict):
                continue
            stype = str(scfg.get("type", "")).lower()
            if stype == "apikey" and str(scfg.get("in", "")).lower() == "query":
                findings.append(
                    make_finding("API003", rel, f"Security scheme '{sname}' passes API key in URL query string.")
                )
            if stype == "http" and str(scfg.get("scheme", "")).lower() == "basic":
                findings.append(
                    make_finding("API004", rel, f"Security scheme '{sname}' uses weak HTTP Basic authentication.")
                )
            if stype == "basic":
                findings.append(
                    make_finding("API004", rel, f"Security scheme '{sname}' uses weak HTTP Basic authentication.")
                )
            if stype == "oauth2":
                flows = scfg.get("flows") or {}
                if isinstance(flows, dict) and ("implicit" in flows or "password" in flows):
                    findings.append(
                        make_finding("API004", rel, f"OAuth2 scheme '{sname}' uses deprecated implicit or password flow.")
                    )

    if not schemes and not global_sec:
        findings.append(make_finding("API002", rel, "OpenAPI specification defines no securitySchemes or global security."))

    paths = spec.get("paths") or {}
    if isinstance(paths, dict):
        for p_str, methods in paths.items():
            if not isinstance(methods, dict):
                continue
            for method, op in methods.items():
                ml = method.lower()
                if ml not in ("get", "post", "put", "patch", "delete") or not isinstance(op, dict):
                    continue
                if ml in ("post", "put", "patch", "delete") and op.get("security") == []:
                    findings.append(
                        make_finding("API002", rel, f"Mutating operation {ml.upper()} {p_str} explicitly disables authentication (security: []).")
                    )
                if ml == "get" and _MUTATING_GET_RE.search(p_str):
                    findings.append(
                        make_finding("API008", rel, f"Potentially state-changing path '{p_str}' exposed via HTTP GET.")
                    )
                params = op.get("parameters") or []
                has_sig_header = False
                if isinstance(params, list):
                    for prm in params:
                        if not isinstance(prm, dict):
                            continue
                        pname = str(prm.get("name", ""))
                        if str(prm.get("in", "")).lower() == "header" and _SIG_HEADER_RE.search(pname):
                            has_sig_header = True
                        if _URL_PARAM_RE.search(pname) and not _is_identifier_param(prm, pname):
                            schema = prm.get("schema") or {}
                            if isinstance(schema, dict) and not schema.get("pattern") and not schema.get("enum"):
                                findings.append(
                                    make_finding("API005", rel, f"Operation {ml.upper()} {p_str} accepts unconstrained URL parameter '{pname}'.")
                                )
                if "webhook" in p_str.lower() and ml == "post" and not has_sig_header:
                    findings.append(
                        make_finding("API006", rel, f"Webhook endpoint POST {p_str} does not declare a signature verification header.")
                    )

    sec_m = _first_real_api_secret(raw_text)
    if sec_m:
        ln = line_number_for_offset(raw_text, sec_m.start())
        findings.append(make_finding("API007", rel, "Hardcoded credential or API key found in OpenAPI spec.", line=ln))

    return findings


def _audit_openapi_yaml_text(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if not re.search(r"^(?:openapi|swagger)\s*:", text, re.MULTILINE):
        return findings
    for off, url in _yaml_servers_http_urls(text):
        ln = line_number_for_offset(text, off)
        findings.append(make_finding("API001", rel, f"OpenAPI server uses insecure HTTP: {url}", line=ln, evidence=line_snippet(text, ln)))
    if re.search(r"^swagger\s*:\s*['\"]?2", text, re.MULTILINE):
        sm = re.search(r"^schemes\s*:\s*(?:\[[^\]]*\bhttp\b[^\]]*\]|(?:\n\s*-\s*http\b))", text, re.MULTILINE | re.IGNORECASE)
        if sm:
            ln = line_number_for_offset(text, sm.start())
            findings.append(make_finding("API001", rel, "Swagger 2.0 spec enables plaintext 'http' scheme.", line=ln))
    if not re.search(r"securitySchemes\s*:|securityDefinitions\s*:|\bsecurity\s*:", text):
        findings.append(make_finding("API002", rel, "OpenAPI YAML defines no securitySchemes or security requirements."))
    for m in re.finditer(r'''in\s*:\s*['"]?query['"]?''', text, re.IGNORECASE):
        window = text[max(0, m.start() - 120) : m.end() + 80]
        if re.search(r'''type\s*:\s*['"]?apiKey['"]?''', window, re.IGNORECASE):
            ln = line_number_for_offset(text, m.start())
            findings.append(make_finding("API003", rel, "OpenAPI apiKey securityScheme passed in URL query string.", line=ln))
    sec_m = _first_real_api_secret(text)
    if sec_m:
        ln = line_number_for_offset(text, sec_m.start())
        findings.append(make_finding("API007", rel, "Hardcoded credential found in OpenAPI YAML spec.", line=ln))
    return findings


def scan_api(target: str | Path) -> ScanResult:
    """Audit OpenAPI / Swagger API specifications."""
    result = ScanResult(subcommand="api", target=str(target), scanners_run=["api"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        if path.suffix.lower() not in (".json", ".yaml", ".yml"):
            continue
        text = safe_read_text(path)
        if not text:
            continue
        if root.is_dir() and not is_api_file(path, text):
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)
        if path.suffix.lower() == ".json":
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                result.findings.extend(_audit_openapi_json(parsed, rel, text))
        else:
            result.findings.extend(_audit_openapi_yaml_text(text, rel))

    result.findings = deduplicate_findings(result.findings)
    return result
