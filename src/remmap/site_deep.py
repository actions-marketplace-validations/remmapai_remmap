"""Deep Live TLS, DNS, DNSSEC & RPKI Auditing ('remmap site <url> --deep', SIT009 - SIT014)."""

from __future__ import annotations

import json
import socket
import ssl
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlparse

from remmap import __version__
from remmap.models import ScanResult, Severity
from remmap.rules import make_finding
from remmap.scanners.common import deduplicate_findings, validate_public_url
from remmap.scanners.site import Fetcher, scan_site

TlsInspector = Callable[[str, int], dict[str, Any]]
DohQuery = Callable[[str, str], dict[str, Any] | None]
RpkiQuery = Callable[[str], dict[str, Any] | None]


def _default_tls_inspect(host: str, port: int = 443) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((host, port), timeout=6) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert() or {}
            proto = ssock.version() or ""
            not_after_raw = cert.get("notAfter", "")
            days_left = None
            if not_after_raw:
                dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (dt - datetime.now(timezone.utc)).days
            return {"ok": True, "protocol": proto, "days_left": days_left, "not_after": not_after_raw}


def _default_doh_query(name: str, qtype: str) -> dict[str, Any] | None:
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(name)}&type={urllib.parse.quote(qtype)}"
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/dns-json", "User-Agent": f"RemMap/{__version__}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read(65536).decode("utf-8", errors="replace"))
    except Exception:
        return None


def _default_rpki_query(ip_addr: str) -> dict[str, Any] | None:
    ni_url = f"https://stat.ripe.net/data/network-info/data.json?resource={urllib.parse.quote(ip_addr)}"
    try:
        with urllib.request.urlopen(urllib.request.Request(ni_url, headers={"User-Agent": f"RemMap/{__version__}"}), timeout=5) as resp:
            ni = json.loads(resp.read(65536).decode("utf-8", errors="replace")).get("data") or {}
        asns = ni.get("asns") or []
        prefix = ni.get("prefix")
        if not asns or not prefix:
            return None
        val_url = (
            f"https://stat.ripe.net/data/rpki-validation/data.json"
            f"?resource={urllib.parse.quote(str(asns[0]))}&prefix={urllib.parse.quote(str(prefix))}"
        )
        with urllib.request.urlopen(urllib.request.Request(val_url, headers={"User-Agent": f"RemMap/{__version__}"}), timeout=5) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", errors="replace")).get("data") or {}
        return {"status": str(data.get("status") or "unknown").lower(), "asn": str(asns[0]), "prefix": str(prefix)}
    except Exception:
        return None


def scan_site_deep(
    url: str,
    *,
    fetcher: Fetcher | None = None,
    tls_inspector: TlsInspector | None = None,
    doh_query: DohQuery | None = None,
    rpki_query: RpkiQuery | None = None,
    resolve_dns: bool = True,
) -> ScanResult:
    """Run standard site checks PLUS deep TLS, SPF, DMARC, CAA, DNSSEC, and RPKI checks with strict SSRF blocking."""
    normalized = url if url.startswith(("http://", "https://")) else f"https://{url}"
    ok, reason = validate_public_url(normalized, resolve_dns=resolve_dns)
    if not ok:
        blocked = ScanResult(subcommand="site", target=normalized, scanners_run=["site"])
        blocked.errors.append(f"Blocked unsafe URL (SSRF protection): {reason}")
        return blocked

    result = scan_site(normalized, fetcher=fetcher, resolve_dns=resolve_dns)
    if result.errors and not result.files_scanned:
        return result

    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    apex = host[4:] if host.startswith("www.") else host
    port = parsed.port or 443

    tls_fn = tls_inspector or _default_tls_inspect
    doh_fn = doh_query or _default_doh_query
    rpki_fn = rpki_query or _default_rpki_query

    try:
        tinfo = tls_fn(host, port)
        proto = str(tinfo.get("protocol") or "")
        days_left = tinfo.get("days_left")
        if not tinfo.get("ok", True):
            result.findings.append(
                make_finding("SIT009", target=normalized, evidence=str(tinfo.get("error") or "TLS handshake failed"), severity=Severity.CRITICAL)
            )
        elif proto in ("TLSv1", "TLSv1.1", "SSLv3"):
            result.findings.append(
                make_finding("SIT009", target=normalized, evidence=f"Deprecated TLS protocol negotiated: {proto}", severity=Severity.HIGH)
            )
        elif isinstance(days_left, int) and days_left < 30:
            sev = Severity.CRITICAL if days_left < 7 else Severity.HIGH
            result.findings.append(
                make_finding("SIT009", target=normalized, evidence=f"TLS certificate expires in {days_left} day(s).", severity=sev)
            )
    except Exception as exc:
        result.findings.append(
            make_finding("SIT009", target=normalized, evidence=f"TLS inspection error: {exc}", severity=Severity.HIGH)
        )

    txt_res = doh_fn(apex, "TXT") or {}
    dmarc_res = doh_fn(f"_dmarc.{apex}", "TXT") or {}
    caa_res = doh_fn(apex, "CAA") or {}
    a_res = doh_fn(host, "A") or {}

    txt_ans = [str(a.get("data", "")) for a in (txt_res.get("Answer") or []) if isinstance(a, dict)]
    spf_recs = [a for a in txt_ans if "v=spf1" in a.lower()]
    if not spf_recs:
        result.findings.append(make_finding("SIT010", target=normalized, evidence=f"No v=spf1 TXT record found on {apex}."))
    elif any("+all" in r.lower() for r in spf_recs):
        result.findings.append(make_finding("SIT010", target=normalized, evidence=f"Permissive SPF +all detected on {apex}.", severity=Severity.CRITICAL))

    dmarc_ans = [str(a.get("data", "")) for a in (dmarc_res.get("Answer") or []) if isinstance(a, dict)]
    dmarc_recs = [a for a in dmarc_ans if "v=dmarc1" in a.lower()]
    if not dmarc_recs:
        result.findings.append(make_finding("SIT011", target=normalized, evidence=f"No v=DMARC1 TXT record at _dmarc.{apex}."))
    elif not any("p=quarantine" in r.lower() or "p=reject" in r.lower() for r in dmarc_recs):
        result.findings.append(make_finding("SIT011", target=normalized, evidence=f"DMARC record at _dmarc.{apex} is not enforced (p=none)."))

    caa_ans = [str(a.get("data", "")) for a in (caa_res.get("Answer") or []) if isinstance(a, dict)]
    if not caa_ans:
        result.findings.append(make_finding("SIT012", target=normalized, evidence=f"No CAA record found on {apex}."))

    dnssec_ad = bool(txt_res.get("AD") or caa_res.get("AD") or dmarc_res.get("AD"))
    if not dnssec_ad:
        result.findings.append(make_finding("SIT013", target=normalized, evidence=f"DNSSEC AD=0 (unsigned or unvalidated) for {apex}."))

    a_ips = [str(a.get("data", "")).strip() for a in (a_res.get("Answer") or []) if isinstance(a, dict) and a.get("type") == 1]
    if a_ips:
        rpki = rpki_fn(a_ips[0])
        if rpki and rpki.get("status") == "invalid":
            result.findings.append(
                make_finding(
                    "SIT014",
                    target=normalized,
                    evidence=f"RPKI ROA INVALID for {a_ips[0]} (ASN {rpki.get('asn')}, prefix {rpki.get('prefix')}).",
                    severity=Severity.CRITICAL,
                )
            )
        elif rpki and rpki.get("status") in ("unknown", "not-found"):
            result.findings.append(
                make_finding(
                    "SIT014",
                    target=normalized,
                    evidence=f"No RPKI ROA found for {a_ips[0]} (ASN {rpki.get('asn')}, prefix {rpki.get('prefix')}).",
                    severity=Severity.MEDIUM,
                )
            )

    result.findings = deduplicate_findings(result.findings)
    return result
