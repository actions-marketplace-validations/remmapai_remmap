"""SSRF-protected HTTPS fetcher (stdlib only) limited to fixed feed hosts."""

from __future__ import annotations

import http.client
import ipaddress
import os
import socket
import ssl
from urllib.parse import urlparse

ALLOWED_HOSTS: frozenset[str] = frozenset(
    {"remmap.com", "www.cisa.gov", "cisa.gov"}
)
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_REDIRECTS = 3
USER_AGENT = "remmap-cra-clock/0.1.0 (+https://remmap.com/tools)"


class UnsafeURLError(ValueError):
    """Raised when a URL fails HTTPS, host allowlist, or public-IP checks."""


def _is_public_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return not (
        ip.is_private
        or ip.is_loopback
        or (ip.version == 4 and ip in ipaddress.ip_network('100.64.0.0/10'))
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _ssl_context() -> ssl.SSLContext:
    cafile = os.environ.get("SSL_CERT_FILE")
    if cafile and os.path.isfile(cafile):
        return ssl.create_default_context(cafile=cafile)
    ctx = ssl.create_default_context()
    if os.path.isfile("/etc/ssl/cert.pem") and not ctx.get_ca_certs():
        ctx.load_verify_locations(cafile="/etc/ssl/cert.pem")
    return ctx


def validate_and_resolve(url: str) -> tuple[str, int, str, str]:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise UnsafeURLError(f"Only HTTPS URLs are permitted, got {parsed.scheme!r}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise UnsafeURLError("URL must include a hostname")
    if parsed.username or parsed.password:
        raise UnsafeURLError("Embedded credentials are not permitted")
    if host not in ALLOWED_HOSTS:
        raise UnsafeURLError(f"Host {host!r} is not an allowed feed host")
    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeURLError(f"DNS resolution failed for {host!r}: {exc}") from exc
    pinned: str | None = None
    for _fam, _t, _p, _c, sockaddr in infos:
        ip_str = sockaddr[0]
        if not _is_public_ip(ip_str):
            raise UnsafeURLError(f"Blocked SSRF target: {host!r} resolved to {ip_str}")
        pinned = pinned or ip_str
    if pinned is None:
        raise UnsafeURLError(f"No DNS records for {host!r}")
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return host, port, path, pinned


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float, context: ssl.SSLContext):
        super().__init__(host=host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def fetch_text(url: str, *, timeout: float = 20.0) -> str:
    current = url
    ctx = _ssl_context()
    for _ in range(MAX_REDIRECTS + 1):
        host, port, path, pinned = validate_and_resolve(current)
        conn = _PinnedHTTPS(host, port, pinned, timeout, ctx)
        try:
            conn.request("GET", path, headers={"Host": host, "User-Agent": USER_AGENT, "Accept": "application/json"})
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location")
                if not loc:
                    raise RuntimeError(f"HTTP {resp.status} redirect without Location")
                from urllib.parse import urljoin

                current = urljoin(current, loc)
                continue
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status} fetching {current}")
            data = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise RuntimeError(f"Response exceeded size cap for {current}")
            return data.decode("utf-8", errors="replace")
        finally:
            conn.close()
    raise RuntimeError(f"Too many redirects fetching {url}")
