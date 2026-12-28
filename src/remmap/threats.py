"""RemMap AI & MCP Security Threat Feed client (remmap threats) with strict SSRF protection."""

from __future__ import annotations

import ipaddress
import json
import socket
import ssl
import urllib.parse
import urllib.request
from typing import Any

from remmap import __version__

DEFAULT_BASE = "https://remmap.com"
FORMATS: dict[str, str] = {
    "json": "/threats.json",
    "atom": "/threats.atom",
    "rss": "/threats.xml",
    "jsonfeed": "/threats.feed.json",
    "stix": "/threats.stix.json",
    "opml": "/threats.opml",
}
SEVERITY_ORDER = ["unknown", "low", "medium", "high", "critical"]

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")  # RFC 6598 / Tailscale
_BLOCKED_HOST_SUFFIXES = (".local", ".localhost", ".internal", ".ts.net", ".lan", ".home.arpa")


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return True
    return False


def validate_feed_url(url: str, *, resolve_dns: bool = True) -> str:
    """Validate a threat-feed URL against SSRF, private IPs, and Tailscale/CGNAT ranges."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Threat feed URL must use https:// (got {parsed.scheme!r})")
    if parsed.username or parsed.password:
        raise ValueError("Threat feed URL must not contain embedded credentials")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Threat feed URL is missing a hostname")
    if host == "localhost" or any(host.endswith(suf) for suf in _BLOCKED_HOST_SUFFIXES):
        raise ValueError(f"Blocked internal/local threat feed hostname: {host!r}")

    # Direct IP literal check
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        if _is_blocked_ip(ip_obj):
            raise ValueError(f"Blocked private/reserved/Tailscale IP address: {host}")
        return url

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"Could not resolve threat feed host {host!r}: {exc}") from exc
        if not infos:
            raise ValueError(f"No DNS records returned for {host!r}")
        for _fam, _type, _proto, _canon, sockaddr in infos:
            addr = sockaddr[0]
            ip_val = ipaddress.ip_address(addr)
            if _is_blocked_ip(ip_val):
                raise ValueError(f"Threat feed host {host!r} resolved to blocked IP {addr}")
    return url


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-validate every HTTP redirect target against SSRF/private-IP rules."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_feed_url(newurl, resolve_dns=True)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def feed_url(
    fmt: str = "json",
    base: str = DEFAULT_BASE,
    severity: str | None = None,
    region: str | None = None,
    source: str | None = None,
    window: str | None = None,
    kev: bool = False,
) -> str:
    """Build a validated public threat-feed URL without performing network I/O."""
    if fmt not in FORMATS:
        raise ValueError(f"Unknown threat feed format: {fmt!r}. Choose from: {', '.join(FORMATS)}")
    validate_feed_url(base, resolve_dns=False)
    q = {k: v for k, v in (("severity", severity), ("region", region), ("source", source), ("window", window)) if v}
    if kev:
        q["kev"] = "1"
    qs = urllib.parse.urlencode(q)
    return base.rstrip("/") + FORMATS[fmt] + ("?" + qs if qs else "")


def fetch_text(url: str, timeout: float = 20.0) -> str:
    """Fetch text from a validated public HTTPS threat-feed URL (SSRF/private-IP blocked)."""
    validate_feed_url(url, resolve_dns=True)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"remmap/{__version__}", "Accept": "*/*"},
    )
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _SafeRedirectHandler(),
    )
    with opener.open(req, timeout=timeout) as resp:
        return resp.read(10 * 1024 * 1024).decode("utf-8")


def fetch_feed(timeout: float = 20.0, **kw: Any) -> dict[str, Any]:
    """Fetch and parse the JSON threat feed."""
    return json.loads(fetch_text(feed_url("json", **kw), timeout=timeout))


def fetch_stix(timeout: float = 20.0, **kw: Any) -> dict[str, Any]:
    """Fetch the STIX 2.1 bundle for OpenCTI, MISP, Splunk, Elastic, Wazuh, and Sentinel."""
    return json.loads(fetch_text(feed_url("stix", **kw), timeout=timeout))


def filter_advisories(
    items: list[dict[str, Any]] | None,
    *,
    min_severity: str | None = None,
    package: str | None = None,
    kev: bool = False,
    severity: str | None = None,
) -> list[dict[str, Any]]:
    """Filter threat-feed advisories by severity, KEV status, and package/title substring."""
    lo = SEVERITY_ORDER.index(min_severity.lower()) if min_severity else -1
    out: list[dict[str, Any]] = []
    for a in items or []:
        sev = str(a.get("severity") or "unknown").lower()
        if lo >= 0 and (SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else 0) < lo:
            continue
        if severity and sev != severity.lower():
            continue
        if kev and not a.get("known_exploited"):
            continue
        if package:
            hay = f"{a.get('package') or ''} {a.get('title') or ''}".lower()
            if package.lower() not in hay:
                continue
        out.append(a)
    return out


def summarize(items: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Summarize filtered threat-feed advisories by severity and KEV count."""
    by: dict[str, int] = {}
    kev = 0
    for a in items or []:
        s = str(a.get("severity") or "unknown").lower()
        by[s] = by.get(s, 0) + 1
        if a.get("known_exploited"):
            kev += 1
    return {"total": len(items or []), "by_severity": by, "known_exploited": kev}
