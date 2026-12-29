"""Public Domain/URL Agent-Readiness & Security Header Checker (SIT001 - SIT008, plus passive exposure checks SIT010-SIT017, MCP002, MCP024, A2A001, A2A003).

Enforces strict SSRF protection blocking private, loopback, link-local, metadata,
and Tailscale CGNAT/ULA IP ranges on initial URLs and all HTTP redirects.
"""

from __future__ import annotations

import urllib.error
import urllib.request
from typing import Callable
from urllib.parse import urljoin, urlparse

from remmap import __version__
from remmap.models import ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import deduplicate_findings, validate_public_url

Fetcher = Callable[[str], tuple[int, dict[str, str], str]]


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urljoin(req.full_url, newurl)
        ok, reason = validate_public_url(resolved, resolve_dns=True)
        if not ok:
            raise urllib.error.URLError(f"SSRF redirect blocked: {reason}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _default_fetch(url: str) -> tuple[int, dict[str, str], str]:
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"RemMap/{__version__} (+https://remmap.com)"},
        method="GET",
    )
    try:
        with opener.open(req, timeout=10) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(65536).decode("utf-8", errors="replace")
            return resp.status, headers, body
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return exc.code, headers, ""


def scan_site(
    url: str,
    *,
    fetcher: Fetcher | None = None,
    resolve_dns: bool = True,
    exposure: bool = True,
    exposure_fetcher=None,
    doh_query=None,
) -> ScanResult:
    """Check a public URL for HTTPS, security headers, CORS, /llms.txt, and security.txt.

    Also runs the passive exposure checks shared with the remmap.com checker (see
    site_exposure): HTTP-to-HTTPS redirect, Referrer-Policy, cookie flags, security.txt
    validity, cleartext links in agent discovery files, MCP endpoint authentication, A2A
    agent card authentication, and SPF, DMARC and DNSSEC over DNS-over-HTTPS.
    """
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"

    result = ScanResult(subcommand="site", target=url, scanners_run=["site"])
    ok, reason = validate_public_url(url, resolve_dns=resolve_dns)
    if not ok:
        result.errors.append(f"Blocked target URL: {reason}")
        return result

    fetch = fetcher or _default_fetch
    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    if parsed.scheme != "https":
        result.findings.append(make_finding("SIT001", url, "Target URL uses plaintext HTTP instead of HTTPS."))

    try:
        _status, headers, _body = fetch(url)
    except Exception as exc:
        result.errors.append(f"Failed to fetch {url}: {exc}")
        return result

    result.files_scanned = 1
    hdr = {k.lower(): v for k, v in headers.items()}

    if parsed.scheme == "https" and "strict-transport-security" not in hdr:
        result.findings.append(make_finding("SIT002", url, "HTTPS response omits Strict-Transport-Security header."))

    csp = hdr.get("content-security-policy", "")
    if not csp:
        result.findings.append(make_finding("SIT003", url, "Response omits Content-Security-Policy header."))
    elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        result.findings.append(make_finding("SIT003", url, "Content-Security-Policy permits unsafe-inline or unsafe-eval.", evidence=csp[:200]))

    if hdr.get("x-content-type-options", "").lower() != "nosniff":
        result.findings.append(make_finding("SIT004", url, "Missing X-Content-Type-Options: nosniff header."))
    if "x-frame-options" not in hdr and "frame-ancestors" not in csp.lower():
        result.findings.append(make_finding("SIT004", url, "Missing X-Frame-Options or CSP frame-ancestors clickjacking protection."))

    if hdr.get("access-control-allow-origin", "").strip() == "*" and hdr.get("access-control-allow-credentials", "").lower() == "true":
        result.findings.append(make_finding("SIT005", url, "Response combines Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true."))

    for banner_key in ("server", "x-powered-by"):
        val = hdr.get(banner_key, "")
        if val and any(ch.isdigit() for ch in val) and ("/" in val or "php" in val.lower() or "express" in val.lower()):
            result.findings.append(
                make_finding("SIT008", url, f"HTTP header '{banner_key}' discloses version banner '{val}'.", evidence=f"{banner_key}: {val}")
            )

    try:
        llms_status, _, _ = fetch(f"{origin}/llms.txt")
        if llms_status >= 400:
            result.findings.append(make_finding("SIT006", f"{origin}/llms.txt", f"/llms.txt returned HTTP {llms_status}."))
    except Exception:
        result.findings.append(make_finding("SIT006", f"{origin}/llms.txt", "Unable to retrieve /llms.txt."))

    try:
        sec_status, _, _ = fetch(f"{origin}/.well-known/security.txt")
        if sec_status >= 400:
            result.findings.append(make_finding("SIT007", f"{origin}/.well-known/security.txt", f"/.well-known/security.txt returned HTTP {sec_status}."))
    except Exception:
        result.findings.append(make_finding("SIT007", f"{origin}/.well-known/security.txt", "Unable to retrieve /.well-known/security.txt."))

    if exposure and (fetcher is None or exposure_fetcher is not None):
        from remmap.scanners.site_exposure import run_exposure_checks

        result.exposure = run_exposure_checks(
            url,
            result,
            fetcher=exposure_fetcher,
            doh_query=doh_query,
            resolve_dns=resolve_dns,
        )
    result.findings = deduplicate_findings(result.findings)
    return result
