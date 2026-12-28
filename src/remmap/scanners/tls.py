"""TLS Certificate, Server Config, Post-Quantum KEX & Live Endpoint Auditor (TLS001-TLS030)."""

from __future__ import annotations

from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.scanners._tls_audit.config_audit import audit_tls_config_file, detect_config_format
from remmap.scanners._tls_audit.live import check_live_endpoint
from remmap.scanners._tls_audit.x509 import audit_certificate_chain, load_certificates_from_path
from remmap.scanners.common import deduplicate_findings, iter_files, rel_target
from remmap.scanners.site import validate_public_url

_CERT_EXTS = {".pem", ".crt", ".cer", ".der"}
_CFG_EXTS = {".conf", ".cfg", ".caddyfile", ".yaml", ".yml", ".toml"}


def is_tls_file(path: Path, text: str | None = None) -> bool:
    """Return True if path is an X.509 certificate or a web/proxy TLS configuration file."""
    suf = path.suffix.lower()
    if suf in _CERT_EXTS:
        if text and "BEGIN CERTIFICATE" in text:
            return True
        return suf == ".der"
    if suf in _CFG_EXTS or path.name.lower() in {"caddyfile", "nginx.conf", "haproxy.cfg"}:
        body = text or ""
        if not body:
            return False
        if not any(
            k in body.lower()
            for k in ("ssl_protocols", "ssl_ciphers", "sslprotocol", "tls_min_version", "ssl-default-bind-ciphers", "minversion", "tls {")
        ):
            return False
        return detect_config_format(body, path.name) != "unknown"
    return False


def _append_tls_findings(findings: list, target: str, result: ScanResult) -> None:
    for item in findings:
        rid = str(getattr(item, "rule_id", ""))
        if rid not in RULES:
            continue
        result.findings.append(
            make_finding(
                rule_id=rid,
                message=str(getattr(item, "message", "")),
                target=target,
                line=int(getattr(item, "line", 1) or 1),
                evidence=str(getattr(item, "evidence", "") or "")[:200],
            )
        )


def scan_tls(target: str | Path) -> ScanResult:
    """Audit X.509 PEM/DER certificate chains and Nginx/Apache/HAProxy/Caddy/Envoy/Traefik TLS configs offline."""
    root = Path(target)
    result = ScanResult(subcommand="tls", target=str(target), scanners_run=["tls"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    paths = [root] if root.is_file() else list(iter_files(root))
    for p in paths:
        suf = p.suffix.lower()
        t = rel_target(p, root)
        if suf in _CERT_EXTS:
            try:
                certs = load_certificates_from_path(p)
            except Exception as exc:
                if root.is_file():
                    result.errors.append(f"{t}: {exc}")
                continue
            if certs:
                result.files_scanned += 1
                _append_tls_findings(audit_certificate_chain(certs, t), t, result)
            continue

        try:
            txt = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if root.is_dir() and not is_tls_file(p, txt):
            continue
        if detect_config_format(txt, p.name) != "unknown":
            try:
                _fmt, findings = audit_tls_config_file(p)
            except Exception as exc:
                result.errors.append(f"{t}: {exc}")
                continue
            result.files_scanned += 1
            _append_tls_findings(findings, t, result)

    result.findings = deduplicate_findings(result.findings)
    return result


def scan_tls_live(target: str, *, resolve_dns: bool = True) -> ScanResult:
    """Audit a live public TLS endpoint (certs, protocols, ciphers, HSTS, OCSP, CT, ALPN, PQC) with strict SSRF blocking."""
    normalized = target if target.startswith(("http://", "https://")) else f"https://{target}"
    result = ScanResult(subcommand="tls", target=target, scanners_run=["tls"])
    ok, reason = validate_public_url(normalized, resolve_dns=resolve_dns)
    if not ok:
        result.errors.append(f"Blocked unsafe target (SSRF protection): {reason}")
        return result
    try:
        live_res = check_live_endpoint(target, allow_private=False)
    except Exception as exc:
        result.errors.append(f"Live TLS audit failed: {exc}")
        return result
    result.files_scanned = 1
    _append_tls_findings(list(getattr(live_res, "findings", [])), target, result)
    result.findings = deduplicate_findings(result.findings)
    return result
