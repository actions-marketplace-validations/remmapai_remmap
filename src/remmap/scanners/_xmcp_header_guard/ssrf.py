"""Strict SSRF, private-IP, and Tailscale guard for live HTTP/HTTPS checks."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")

BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.goog",
})


class SSRFBlockedError(ValueError):
    """Raised when a target URL resolves to a blocked or non-public address."""


def is_blocked_ip(ip_str: str) -> tuple[bool, str]:
    """Return (True, reason) if ip_str is non-public, private, loopback, link-local, or Tailscale."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True, f"invalid IP address: {ip_str}"

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if ip.is_loopback:
        return True, f"loopback address blocked ({ip})"
    if ip.is_link_local:
        return True, f"link-local address blocked ({ip})"
    if ip.is_private:
        return True, f"private network address blocked ({ip})"
    if ip.is_multicast:
        return True, f"multicast address blocked ({ip})"
    if ip.is_unspecified:
        return True, f"unspecified address blocked ({ip})"
    if ip.is_reserved:
        return True, f"reserved address blocked ({ip})"
    if isinstance(ip, ipaddress.IPv4Address) and ip in TAILSCALE_CGNAT:
        return True, f"CGNAT/Tailscale address blocked ({ip})"
    return False, ""


def validate_public_url(
    url: str,
    *,
    allow_private: bool = False,
    resolver=socket.getaddrinfo,
) -> tuple[str, list[str]]:
    """Validate an http:// or https:// URL and resolve its IPs against SSRF rules.

    Accepts both HTTP and HTTPS public URLs. Refuses non-HTTP schemes, embedded
    credentials, and private/loopback/link-local/Tailscale IPs unless allow_private=True.
    """
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise SSRFBlockedError(f"unsupported URL scheme '{parsed.scheme}'; only http and https are allowed")

    if parsed.username or parsed.password:
        raise SSRFBlockedError("URLs with embedded credentials are not allowed")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError("URL is missing a hostname")

    if not allow_private:
        if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal") or hostname.endswith(".ts.net"):
            raise SSRFBlockedError(f"blocked private/local hostname: {hostname}")

    # Direct IP literal check first
    try:
        ipaddress.ip_address(hostname)
        is_literal = True
    except ValueError:
        is_literal = False

    resolved_ips: list[str] = []
    if is_literal:
        resolved_ips.append(hostname)
    else:
        port = parsed.port or (443 if scheme == "https" else 80)
        try:
            infos = resolver(hostname, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise SSRFBlockedError(f"DNS resolution failed for {hostname}: {exc}") from exc
        for info in infos:
            sockaddr = info[4]
            if sockaddr and sockaddr[0] not in resolved_ips:
                resolved_ips.append(sockaddr[0])
        if not resolved_ips:
            raise SSRFBlockedError(f"DNS resolution returned no addresses for {hostname}")

    if not allow_private:
        for ip_str in resolved_ips:
            blocked, reason = is_blocked_ip(ip_str)
            if blocked:
                raise SSRFBlockedError(f"target {hostname} resolved to blocked address: {reason}")

    return url, resolved_ips
