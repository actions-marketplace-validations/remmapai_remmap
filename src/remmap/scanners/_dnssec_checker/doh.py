"""DNS-over-HTTPS (RFC 8484 JSON) client and target/resolver safety checks. Standard library only."""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from . import __version__

DEFAULT_RESOLVERS = ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"]
USER_AGENT = "remmap-dnssec-checker/" + __version__ + " (+https://github.com/remmapai/remmap-dnssec-checker)"
TIMEOUT = 10
MAX_RESPONSE = 1_000_000

TYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
    43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 50: "NSEC3", 51: "NSEC3PARAM", 52: "TLSA", 257: "CAA",
}
TYPE_CODES = {v: k for k, v in TYPE_NAMES.items()}

BLOCKED_SUFFIXES = (
    ".local", ".localhost", ".internal", ".intranet", ".lan", ".home", ".corp", ".localdomain",
    ".home.arpa", ".ts.net", ".onion", ".alt", ".invalid", ".test", ".arpa",
)
BLOCKED_EXACT = {"localhost", "local", "broadcasthost", "home.arpa", "ts.net"}

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


class TargetRejected(ValueError):
    """The requested domain or resolver is not allowed."""


class ResolverError(RuntimeError):
    """No resolver returned a usable answer."""


def normalize_domain(raw: str) -> str:
    """Validate and normalize a public domain name; raise TargetRejected otherwise."""
    if not isinstance(raw, str):
        raise TargetRejected("domain must be a string")
    name = raw.strip().rstrip(".").lower()
    if not name:
        raise TargetRejected("empty domain")
    if any(c in name for c in "/:@?#\\ \t") or "://" in name:
        raise TargetRejected("domain must be a bare host name, not a URL, address with a port, or path")
    if not name.isascii():
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            raise TargetRejected("domain is not a valid internationalized name")
    if len(name) > 253:
        raise TargetRejected("domain is too long")
    try:
        ipaddress.ip_address(name.strip("[]"))
    except ValueError:
        pass
    else:
        raise TargetRejected("IP addresses are not accepted; give a public domain name")
    labels = name.split(".")
    if len(labels) < 2:
        raise TargetRejected("single-label names are not accepted; give a public domain name")
    for label in labels:
        if not _LABEL.match(label):
            raise TargetRejected("invalid label in domain: " + repr(label))
    if name in BLOCKED_EXACT or name.endswith(BLOCKED_SUFFIXES):
        raise TargetRejected("local, private, special-use and Tailscale (.ts.net) names are not queried")
    if labels[-1].isdigit():
        raise TargetRejected("numeric top-level labels are not accepted")
    return name


def _host_is_blocked(host: str) -> bool:
    host = host.strip("[]").rstrip(".").lower()
    if host in BLOCKED_EXACT or host.endswith(BLOCKED_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host
    return not ip.is_global


def validate_resolver(url: str) -> str:
    """Allow only https resolver URLs on public hosts."""
    parts = urllib.parse.urlsplit(url.strip())
    if parts.scheme != "https":
        raise TargetRejected("resolver URL must use https")
    if not parts.hostname:
        raise TargetRejected("resolver URL has no host")
    if parts.username or parts.password:
        raise TargetRejected("resolver URL must not contain credentials")
    if _host_is_blocked(parts.hostname):
        raise TargetRejected("resolver host is local, private or special-use")
    return url.strip()


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        validate_resolver(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def http_get_json(url: str) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(_SafeRedirect)
    with opener.open(req, timeout=TIMEOUT) as resp:
        body = resp.read(MAX_RESPONSE + 1)
    if len(body) > MAX_RESPONSE:
        raise ResolverError("resolver response too large")
    data = json.loads(body.decode("utf-8"))
    if not isinstance(data, dict) or "Status" not in data:
        raise ResolverError("resolver response is not DNS JSON")
    return data


class DohClient:
    """Query DoH JSON resolvers with fallback. The fetch function is injectable for offline tests."""

    def __init__(self, resolvers: list[str] | None = None, fetch: Callable[[str], dict[str, Any]] | None = None):
        self.resolvers = [validate_resolver(r) for r in (resolvers or DEFAULT_RESOLVERS)]
        self.fetch = fetch or http_get_json
        self.queries = 0
        self.used: list[str] = []

    def query(self, name: str, rtype: str | int, cd: bool = False, do: bool = True) -> dict[str, Any]:
        params = {"name": name, "type": str(rtype)}
        if cd:
            params["cd"] = "true"
        if do:
            params["do"] = "true"
        errors = []
        for resolver in self.resolvers:
            url = resolver + ("&" if "?" in resolver else "?") + urllib.parse.urlencode(params)
            self.queries += 1
            try:
                data = self.fetch(url)
            except (urllib.error.URLError, OSError, ValueError, ResolverError) as exc:
                errors.append(urllib.parse.urlsplit(resolver).hostname + ": " + type(exc).__name__)
                continue
            if resolver not in self.used:
                self.used.append(resolver)
            return data
        raise ResolverError("all resolvers failed (" + "; ".join(errors) + ")")


def answers(resp: dict[str, Any] | None, rtype: str | int, name: str | None = None) -> list[dict[str, Any]]:
    """Return Answer records of a type, optionally restricted to an owner name."""
    if not resp:
        return []
    code = TYPE_CODES.get(rtype, rtype) if isinstance(rtype, str) else rtype
    out = []
    for rr in resp.get("Answer") or []:
        if not isinstance(rr, dict) or rr.get("type") != code:
            continue
        if name is not None and str(rr.get("name", "")).rstrip(".").lower() != name.rstrip(".").lower():
            continue
        out.append(rr)
    return out


def rrsigs(resp: dict[str, Any] | None, covered: str | None = None) -> list[dict[str, Any]]:
    out = []
    for rr in answers(resp, "RRSIG"):
        parts = str(rr.get("data", "")).split()
        if covered and (not parts or parts[0].upper() != covered.upper()):
            continue
        out.append(rr)
    return out


def txt_strings(data: str) -> str:
    """Join the quoted character-strings of a TXT record presentation."""
    data = data.strip()
    if '"' not in data:
        return data
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
    if not parts:
        return data.strip('"')
    return "".join(p.replace('\\"', '"').replace("\\\\", "\\") for p in parts)
