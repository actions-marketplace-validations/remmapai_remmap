"""Tests for the passive site exposure checks shared with the remmap.com checker."""

from __future__ import annotations

import json

import pytest

from remmap.scanners.site import scan_site
from remmap.scanners.site_exposure import (
    a2a_has_auth,
    cookie_problems,
    exposure_score,
    mcp_endpoints,
    run_exposure_checks,
    security_txt_problems,
)
from remmap.models import ScanResult

GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'none'; script-src 'none'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
}
SEC_TXT = "Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n"


def make_fetch(pages=None, http_status=301, http_location="https://example.com/", cookies=None, http_cookies=None, https_error=""):
    pages = pages or {}
    calls = []

    def fetch(url, follow=True):
        calls.append((url, follow))
        if url.startswith("http://"):
            return http_status, ({"location": http_location} if http_location else {}), "", list(http_cookies or []), url, ""
        if url == "https://example.com/" and https_error:
            return 0, {}, "", [], url, https_error
        if url in pages:
            st, hdrs, body = pages[url]
            return st, {k.lower(): v for k, v in hdrs.items()}, body, [], url, ""
        if url == "https://example.com/":
            return 200, dict(GOOD_HEADERS), "<html></html>", list(cookies or []), url, ""
        return 404, {}, "", [], url, ""

    fetch.calls = calls
    return fetch


def make_doh(txt=None, dmarc=None, ad=False):
    def doh(name, qtype):
        if name.startswith("_dmarc."):
            return {"AD": ad, "Answer": [{"type": 16, "data": d} for d in (dmarc or [])]}
        return {"AD": ad, "Answer": [{"type": 16, "data": d} for d in (txt or [])]}

    return doh


def run(fetch=None, doh=None):
    res = ScanResult(subcommand="site", target="https://example.com")
    rows = run_exposure_checks(
        "https://example.com",
        res,
        fetcher=fetch or make_fetch(),
        doh_query=doh or make_doh(txt=['"v=spf1 -all"'], dmarc=['"v=DMARC1; p=reject"'], ad=True),
        resolve_dns=False,
    )
    return {r["id"]: r for r in rows}, res


def test_hardened_site_passes_everything():
    rows, res = run(make_fetch(pages={"https://example.com/.well-known/security.txt": (200, {}, SEC_TXT)}))
    assert rows["https_redirect"]["status"] == "pass"
    assert rows["tls_transport"]["status"] == "pass"
    for k in ("hsts", "csp", "nosniff", "framing", "referrer_policy", "security_txt", "spf", "dmarc", "dnssec"):
        assert rows[k]["status"] == "pass", k
    assert rows["cookie_flags"]["status"] == "na"
    assert rows["mcp_endpoint_auth"]["status"] == "na"
    assert rows["a2a_card_auth"]["status"] == "na"
    assert res.findings == []
    assert exposure_score(list(rows.values())) == 100


def test_http_not_redirecting_to_https_fails():
    rows, res = run(make_fetch(http_status=200, http_location=""))
    assert rows["https_redirect"]["status"] == "fail"
    assert "SIT001" in {f.rule_id for f in res.findings}


def test_http_redirect_to_http_is_partial():
    rows, _ = run(make_fetch(http_status=302, http_location="http://example.com/home"))
    assert rows["https_redirect"]["status"] == "partial"


def test_tls_error_fails_transport():
    rows, res = run(make_fetch(https_error="certificate verify failed"))
    assert rows["tls_transport"]["status"] == "fail"
    assert "TLS" in rows["https_redirect"]["evidence"]


def test_missing_headers():
    pages = {"https://example.com/": (200, {"content-security-policy": "script-src 'unsafe-inline'"}, "")}
    rows, res = run(make_fetch(pages=pages))
    assert rows["hsts"]["status"] == "fail"
    assert rows["csp"]["status"] == "partial"
    assert rows["nosniff"]["status"] == "fail"
    assert rows["framing"]["status"] == "fail"
    assert rows["referrer_policy"]["status"] == "fail"
    assert "SIT015" in {f.rule_id for f in res.findings}


def test_weak_referrer_policy_partial():
    pages = {"https://example.com/": (200, {**GOOD_HEADERS, "referrer-policy": "unsafe-url"}, "")}
    rows, _ = run(make_fetch(pages=pages))
    assert rows["referrer_policy"]["status"] == "partial"


def test_hsts_max_age_zero_fails():
    pages = {"https://example.com/": (200, {**GOOD_HEADERS, "strict-transport-security": "max-age=0"}, "")}
    rows, res = run(make_fetch(pages=pages))
    assert rows["hsts"]["status"] == "fail"
    assert "SIT002" in {f.rule_id for f in res.findings}


def test_cookie_flags():
    assert cookie_problems("a=1; Secure; HttpOnly; SameSite=Lax") == []
    assert cookie_problems("a=1; Path=/") == ["Secure", "HttpOnly", "SameSite"]
    rows, res = run(make_fetch(cookies=["sid=abc; Path=/", "ok=1; Secure; HttpOnly; SameSite=Strict"]))
    assert rows["cookie_flags"]["status"] == "fail"
    assert "sid" in rows["cookie_flags"]["evidence"]
    assert "abc" not in rows["cookie_flags"]["evidence"]
    assert "SIT016" in {f.rule_id for f in res.findings}
    rows, _ = run(make_fetch(cookies=["ok=1; secure; httponly; samesite=lax"]))
    assert rows["cookie_flags"]["status"] == "pass"


def test_security_txt_validity():
    assert security_txt_problems(SEC_TXT) == []
    assert "missing required Expires field" in security_txt_problems("Contact: mailto:a@example.com\n")
    assert "Expires date is in the past" in security_txt_problems("Contact: mailto:a@example.com\nExpires: 2020-01-01T00:00:00Z\n")
    assert security_txt_problems("<!doctype html><html></html>")[0].startswith("returns an HTML")
    rows, res = run(make_fetch(pages={"https://example.com/.well-known/security.txt": (200, {}, "Contact: mailto:a@example.com\n")}))
    assert rows["security_txt"]["status"] == "partial"
    assert "SIT007" in {f.rule_id for f in res.findings}


def test_cleartext_links_in_discovery_files():
    pages = {
        "https://example.com/llms.txt": (200, {}, "# Site\n- [Docs](http://docs.example.com/)\n- [Local](http://localhost:3000/)\n"),
        "https://example.com/.well-known/agent-card.json": (200, {}, json.dumps({"name": "a", "url": "http://example.com/a2a"})),
    }
    rows, res = run(make_fetch(pages=pages))
    assert rows["cleartext_links"]["status"] == "fail"
    ids = {f.rule_id for f in res.findings}
    assert "SIT017" in ids and "A2A001" in ids


def test_mcp_endpoint_without_auth():
    manifest = {"endpoint": "https://example.com/mcp", "authentication": {"required": False, "type": "none"}}
    pages = {"https://example.com/.well-known/mcp.json": (200, {}, json.dumps(manifest))}
    fetch = make_fetch(pages=pages)
    rows, res = run(fetch)
    assert rows["mcp_endpoint_auth"]["status"] == "fail"
    assert "MCP024" in {f.rule_id for f in res.findings}
    assert ("https://example.com/mcp", False) in fetch.calls


def test_mcp_endpoint_requiring_auth_passes():
    manifest = {"remotes": [{"url": "https://example.com/mcp"}]}
    pages = {
        "https://example.com/.well-known/mcp.json": (200, {}, json.dumps(manifest)),
        "https://example.com/mcp": (401, {}, ""),
    }
    rows, res = run(make_fetch(pages=pages))
    assert rows["mcp_endpoint_auth"]["status"] == "pass"
    assert "MCP024" not in {f.rule_id for f in res.findings}


def test_mcp_cleartext_endpoint_flagged():
    manifest = {"endpoint": "http://mcp.example.com/mcp"}
    pages = {"https://example.com/.well-known/mcp.json": (200, {}, json.dumps(manifest)), "http://mcp.example.com/mcp": (401, {}, "")}
    rows, res = run(make_fetch(pages=pages))
    assert rows["cleartext_links"]["status"] == "fail"
    assert "MCP002" in {f.rule_id for f in res.findings}


def test_mcp_private_endpoint_not_requested():
    manifest = {"endpoint": "http://127.0.0.1/mcp"}
    pages = {"https://example.com/.well-known/mcp.json": (200, {}, json.dumps(manifest))}
    fetch = make_fetch(pages=pages)
    rows, _ = run(fetch)
    assert not any("127.0.0.1" in u for u, _ in fetch.calls)
    assert rows["mcp_endpoint_auth"]["status"] == "pass"


def test_a2a_card_auth():
    assert a2a_has_auth({"securitySchemes": {"oauth": {"type": "oauth2"}}})
    assert not a2a_has_auth({"securitySchemes": {}, "security": []})
    assert mcp_endpoints({"endpoint": "/mcp"}, "https://example.com/.well-known/mcp.json") == ["https://example.com/mcp"]
    pages = {"https://example.com/.well-known/agent-card.json": (200, {}, json.dumps({"name": "a", "url": "https://example.com/a2a", "securitySchemes": {"k": {"type": "apiKey"}}}))}
    rows, _ = run(make_fetch(pages=pages))
    assert rows["a2a_card_auth"]["status"] == "pass"
    pages = {"https://example.com/.well-known/agent-card.json": (200, {}, json.dumps({"name": "a", "url": "https://example.com/a2a"}))}
    rows, res = run(make_fetch(pages=pages))
    assert rows["a2a_card_auth"]["status"] == "fail"
    assert "A2A003" in {f.rule_id for f in res.findings}


def test_dns_email_and_dnssec():
    rows, res = run(doh=make_doh(txt=[], dmarc=[], ad=False))
    assert rows["spf"]["status"] == "fail"
    assert rows["dmarc"]["status"] == "fail"
    assert rows["dnssec"]["status"] == "partial"
    rows, _ = run(doh=make_doh(txt=['"v=spf1 +all"'], dmarc=['"v=DMARC1; p=none"']))
    assert rows["spf"]["status"] == "fail"
    assert rows["dmarc"]["status"] == "partial"
    rows, _ = run(doh=lambda n, t: None)
    assert rows["spf"]["status"] == "na" and rows["dnssec"]["status"] == "na"


@pytest.mark.parametrize("blocked", ["http://127.0.0.1/", "http://localhost/", "http://169.254.169.254/", "http://10.0.0.1/", "http://192.168.1.1/"])
def test_exposure_keeps_ssrf_blocking(blocked):
    called = []
    res = scan_site(blocked, resolve_dns=False, exposure_fetcher=lambda u, f=True: called.append(u) or (200, {}, "", [], u, ""))
    assert res.errors
    assert called == []


def test_scan_site_with_injected_exposure_fetcher_populates_rows():
    def base(url):
        return 200, dict(GOOD_HEADERS), ""

    res = scan_site(
        "https://example.com",
        fetcher=base,
        resolve_dns=False,
        exposure_fetcher=make_fetch(pages={"https://example.com/.well-known/security.txt": (200, {}, SEC_TXT)}),
        doh_query=make_doh(txt=['"v=spf1 -all"'], dmarc=['"v=DMARC1; p=reject"'], ad=True),
    )
    assert len(res.exposure) == 15
    assert exposure_score(res.exposure) == 100
