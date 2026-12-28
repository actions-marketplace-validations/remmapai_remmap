"""Optional HTTPS metadata and JWKS fetcher with strict SSRF protection."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from . import __version__

USER_AGENT = f"remmap-mcp-auth-audit/{__version__} (+https://github.com/remmapai/remmap-mcp-auth-audit)"
TIMEOUT = 15
MAX_RESPONSE = 2_000_000
MAX_REDIRECTS = 3

BLOCKED_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".intranet",
    ".lan",
    ".home",
    ".corp",
    ".localdomain",
    ".home.arpa",
    ".ts.net",
    ".onion",
    ".alt",
    ".invalid",
    ".test",
)
BLOCKED_EXACT = {"localhost", "local", "broadcasthost", "home.arpa", "ts.net", "metadata.google.internal"}
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("fd00:ec2::254"),
}


class TargetRejected(ValueError):
    """The target URL is blocked by SSRF or scheme policy."""


class FetchError(RuntimeError):
    """The remote endpoint did not return a valid JSON response."""


def is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip in _METADATA_IPS:
        return False
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return False
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    return bool(ip.is_global)


def _host_blocked(host: str) -> bool:
    cleaned = host.strip("[]").rstrip(".").lower()
    if not cleaned:
        return True
    if cleaned in BLOCKED_EXACT or cleaned.endswith(BLOCKED_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return "." not in cleaned
    return not is_public_ip(ip)


def validate_url(url: str) -> str:
    raw = url.strip()
    parts = urllib.parse.urlsplit(raw)
    if parts.scheme.lower() != "https":
        raise TargetRejected("live fetch URL must use https://")
    if not parts.hostname:
        raise TargetRejected("live fetch URL has no hostname")
    if parts.username or parts.password:
        raise TargetRejected("live fetch URL must not contain embedded credentials")
    if _host_blocked(parts.hostname):
        raise TargetRejected(f"live fetch host '{parts.hostname}' is local, private, or special-use")
    return raw


def check_resolved_public(
    host: str,
    port: int = 443,
    resolver: Callable[..., Any] | None = None,
) -> None:
    resolver = resolver or socket.getaddrinfo
    try:
        infos = resolver(host, port, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise FetchError(f"could not resolve host '{host}': {exc}") from exc
    if not infos:
        raise FetchError(f"no DNS records returned for host '{host}'")
    for info in infos:
        addr = str(info[4][0]).split("%")[0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError as exc:
            raise TargetRejected(f"host '{host}' resolved to an unparsable address") from exc
        if not is_public_ip(ip):
            raise TargetRejected(f"host '{host}' resolves to a non-public address ({ip})")


def ssl_context() -> ssl.SSLContext:
    """Default TLS verification with system CA bundle fallback for macOS Python builds."""
    ctx = ssl.create_default_context()
    if ctx.cert_store_stats().get("x509_ca", 0) == 0 and not os.environ.get("SSL_CERT_FILE"):
        for cafile in (
            "/etc/ssl/cert.pem",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/certs/ca-certificates.crt",
        ):
            if os.path.exists(cafile):
                ctx.load_verify_locations(cafile=cafile)
                break
    return ctx


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, resolver: Callable[..., Any] | None = None) -> None:
        super().__init__()
        self._resolver = resolver
        self._count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        self._count += 1
        if self._count > MAX_REDIRECTS:
            raise FetchError("too many redirects")
        resolved_url = urllib.parse.urljoin(req.full_url, newurl)
        validate_url(resolved_url)
        parts = urllib.parse.urlsplit(resolved_url)
        check_resolved_public(parts.hostname or "", parts.port or 443, resolver=self._resolver)
        return super().redirect_request(req, fp, code, msg, headers, resolved_url)


def fetch_json(
    url: str,
    *,
    timeout: int = TIMEOUT,
    resolver: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Fetch a public HTTPS JSON document with strict SSRF and size limits."""
    clean = validate_url(url)
    parts = urllib.parse.urlsplit(clean)
    check_resolved_public(parts.hostname or "", parts.port or 443, resolver=resolver)

    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl_context()),
        _SafeRedirect(resolver=resolver),
    )
    req = urllib.request.Request(
        clean,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_RESPONSE + 1)
    except TargetRejected:
        raise
    except urllib.error.HTTPError as exc:
        raise FetchError(f"HTTP {exc.code} fetching {clean}") from exc
    except urllib.error.URLError as exc:
        raise FetchError(f"network error fetching {clean}: {exc.reason}") from exc
    except OSError as exc:
        raise FetchError(f"I/O error fetching {clean}: {exc}") from exc

    if len(raw) > MAX_RESPONSE:
        raise FetchError(f"response from {clean} exceeded {MAX_RESPONSE} bytes")
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise FetchError(f"response from {clean} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise FetchError(f"JSON response from {clean} must be an object")
    return data
