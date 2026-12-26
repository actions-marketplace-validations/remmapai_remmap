"""Tests for Public Site Checker (SIT001 - SIT008) and strict SSRF / Tailscale blocking."""

from __future__ import annotations

import pytest

from remmap.scanners.common import is_blocked_ip, validate_public_url
from remmap.scanners.site import scan_site


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/",
        "http://localhost:8080/",
        "http://10.0.0.1/",
        "http://172.16.0.5/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/",
        "http://100.100.100.100/",
        "https://my-node.tailnet.ts.net/",
        "https://printer.local/",
        "https://metadata.google.internal/",
        "file:///etc/passwd",
        "ftp://example.com/",
    ],
)
def test_ssrf_blocks_private_metadata_and_tailscale(blocked_url: str):
    ok, reason = validate_public_url(blocked_url, resolve_dns=False)
    assert not ok
    assert reason

    res = scan_site(blocked_url, resolve_dns=False)
    assert res.errors
    assert res.files_scanned == 0


def test_is_blocked_ip_checks():
    assert is_blocked_ip("100.127.255.254")  # Tailscale CGNAT
    assert is_blocked_ip("fd7a:115c:a1e0::1")  # Tailscale IPv6 ULA
    assert is_blocked_ip("169.254.169.254")
    assert not is_blocked_ip("93.184.216.34")


def test_site_all_rules_with_mock_fetcher():
    def bad_fetcher(url: str):
        if url.endswith("/llms.txt") or url.endswith("/security.txt"):
            return 404, {}, ""
        return (
            200,
            {
                "access-control-allow-origin": "*",
                "access-control-allow-credentials": "true",
                "server": "Apache/2.4.57",
            },
            "<html></html>",
        )

    res_http = scan_site("http://93.184.216.34", fetcher=bad_fetcher, resolve_dns=False)
    ids_http = {f.rule_id for f in res_http.findings}
    assert "SIT001" in ids_http
    assert "SIT003" in ids_http
    assert "SIT004" in ids_http
    assert "SIT005" in ids_http
    assert "SIT006" in ids_http
    assert "SIT007" in ids_http
    assert "SIT008" in ids_http

    res_https = scan_site("https://93.184.216.34", fetcher=bad_fetcher, resolve_dns=False)
    assert "SIT002" in {f.rule_id for f in res_https.findings}


def test_site_hardened_headers_zero_findings():
    def good_fetcher(url: str):
        return (
            200,
            {
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                "x-content-type-options": "nosniff",
                "x-frame-options": "DENY",
                "server": "cloudflare",
            },
            "ok",
        )

    res = scan_site("https://93.184.216.34", fetcher=good_fetcher, resolve_dns=False)
    assert res.findings == []
