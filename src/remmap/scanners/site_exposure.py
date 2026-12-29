"""Passive public-site exposure checks shared with the remmap.com checker.

Runs only read-only GET requests (redirects re-validated against the SSRF guard) and
DNS-over-HTTPS lookups. No port scans, fuzzing, authentication attempts, or MCP tool calls.

Rule mapping (same ids as the remmap.com "Exposure" section):
  SIT001 HTTPS and HTTP-to-HTTPS redirect      SIT010 SPF
  SIT002 HSTS                                  SIT011 DMARC
  SIT003 Content-Security-Policy               SIT013 DNSSEC (AD flag)
  SIT004 X-Content-Type-Options / framing      SIT015 Referrer-Policy
  SIT007 security.txt (RFC 9116)                SIT016 Cookie flags
  SIT017 cleartext http:// links in llms.txt, agent cards or MCP manifests
  MCP002 MCP endpoint advertised over plain HTTP
  MCP024 MCP endpoint reachable without authentication
  A2A001 A2A Agent Card endpoint over cleartext HTTP
  A2A003 A2A Agent Card declares no authentication
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

from remmap import __version__
from remmap.models import ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import validate_public_url

# (status, headers, body, set_cookie_values, final_url, error)
ExposureResponse = tuple[int, dict[str, str], str, list[str], str, str]
ExposureFetcher = Callable[..., ExposureResponse]
DohQuery = Callable[[str, str], "dict[str, Any] | None"]

_UA = f"RemMap/{__version__} (+https://remmap.com)"
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urljoin(req.full_url, newurl)
        ok, reason = validate_public_url(resolved, resolve_dns=True)
        if not ok:
            raise urllib.error.URLError(f"SSRF redirect blocked: {reason}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def default_exposure_fetch(url: str, follow: bool = True) -> ExposureResponse:
    ok, reason = validate_public_url(url, resolve_dns=True)
    if not ok:
        return 0, {}, "", [], url, f"SSRF_BLOCKED: {reason}"
    opener = urllib.request.build_opener(_SafeRedirect() if follow else _NoRedirect())
    req = urllib.request.Request(url, headers={"User-Agent": _UA}, method="GET")
    try:
        with opener.open(req, timeout=10) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            cookies = list(resp.headers.get_all("Set-Cookie") or [])
            body = resp.read(262144).decode("utf-8", errors="replace")
            return resp.status, hdrs, body, cookies, resp.geturl(), ""
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        cookies = list(exc.headers.get_all("Set-Cookie") or []) if exc.headers else []
        return exc.code, hdrs, "", cookies, url, ""
    except Exception as exc:
        return 0, {}, "", [], url, str(getattr(exc, "reason", exc))


def default_doh(name: str, qtype: str) -> "dict[str, Any] | None":
    url = "https://cloudflare-dns.com/dns-query?name=" + urllib.parse.quote(name) + "&type=" + urllib.parse.quote(qtype)
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": _UA})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read(65536).decode("utf-8", errors="replace"))
    except Exception:
        return None


def _cleartext_remote(u: str) -> bool:
    try:
        p = urlparse(u)
    except Exception:
        return False
    host = (p.hostname or "").lower()
    return p.scheme == "http" and bool(host) and host not in _LOCAL_HOSTS and not host.endswith(".localhost")


def _walk_urls(obj: Any, out: list[str]) -> None:
    if isinstance(obj, str):
        if obj.startswith(("http://", "https://")):
            out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            _walk_urls(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _walk_urls(v, out)


def _json(status: int, body: str) -> Any:
    if status != 200 or not body.strip() or body.lstrip()[:1] not in "{[":
        return None
    try:
        return json.loads(body)
    except Exception:
        return None


def _is_url(v: Any) -> bool:
    return isinstance(v, str) and v.startswith(("http://", "https://", "/"))


def mcp_endpoints(doc: Any, base: str) -> list[str]:
    found: list[str] = []
    docs = doc if isinstance(doc, list) else [doc]
    for d in docs:
        if not isinstance(d, dict):
            continue
        for key in ("endpoint", "url"):
            if _is_url(d.get(key)):
                found.append(urljoin(base, d[key]))
        for key in ("remotes", "endpoints", "servers"):
            items = d.get(key)
            if isinstance(items, list):
                for it in items:
                    v = (it.get("url") or it.get("endpoint")) if isinstance(it, dict) else it
                    if _is_url(v):
                        found.append(urljoin(base, v))
    out: list[str] = []
    for f in found:
        if f not in out:
            out.append(f)
    return out[:3]


def mcp_declares_no_auth(doc: Any) -> bool:
    docs = doc if isinstance(doc, list) else [doc]
    for d in docs:
        if not isinstance(d, dict):
            continue
        auth = d.get("authentication")
        if isinstance(auth, dict) and (auth.get("required") is False or str(auth.get("type", "")).lower() == "none"):
            return True
        if d.get("auth") in (False, "none"):
            return True
    return False


def a2a_has_auth(card: dict) -> bool:
    schemes = card.get("securitySchemes")
    if isinstance(schemes, dict) and schemes:
        return not all(
            isinstance(v, dict) and str(v.get("type", "")).lower() in ("none", "anonymous") for v in schemes.values()
        )
    sec = card.get("security")
    if isinstance(sec, list) and any(isinstance(s, dict) and s for s in sec):
        return True
    auth = card.get("authentication")
    if isinstance(auth, dict) and (auth.get("schemes") or auth.get("required") is True):
        return True
    return False


def security_txt_problems(body: str, now: "datetime | None" = None) -> list[str]:
    if re.search(r"<html|<body|<!doctype html", body[:2000], re.I):
        return ["returns an HTML page instead of a security.txt file"]
    problems: list[str] = []
    if not re.search(r"^Contact\s*:\s*\S+", body, re.I | re.M):
        problems.append("missing required Contact field")
    m = re.search(r"^Expires\s*:\s*(\S+)", body, re.I | re.M)
    if not m:
        problems.append("missing required Expires field")
    else:
        raw = m.group(1)
        raw = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        try:
            exp = datetime.fromisoformat(raw)
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp < (now or datetime.now(timezone.utc)):
                problems.append("Expires date is in the past")
        except ValueError:
            problems.append("Expires field is not an RFC 3339 timestamp")
    return problems


def cookie_problems(cookie: str) -> list[str]:
    attrs = [a.strip().lower() for a in cookie.split(";")[1:]]
    missing = []
    if "secure" not in attrs:
        missing.append("Secure")
    if "httponly" not in attrs:
        missing.append("HttpOnly")
    if not any(a.startswith("samesite") for a in attrs):
        missing.append("SameSite")
    return missing


def _txt_answers(res: "dict[str, Any] | None") -> list[str]:
    out = []
    for a in (res or {}).get("Answer") or []:
        if isinstance(a, dict) and a.get("type") == 16:
            out.append(str(a.get("data", "")).replace('" "', "").strip('"'))
    return out


def run_exposure_checks(
    url: str,
    result: ScanResult,
    *,
    fetcher: "ExposureFetcher | None" = None,
    doh_query: "DohQuery | None" = None,
    resolve_dns: bool = True,
) -> list[dict[str, Any]]:
    """Append exposure findings to the result and return per-check summary rows."""
    fetch = fetcher or default_exposure_fetch
    doh = doh_query or default_doh
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    netloc = parsed.netloc
    https_origin = f"https://{netloc}"
    apex = host[4:] if host.startswith("www.") else host
    rows: list[dict[str, Any]] = []

    def row(cid: str, name: str, rule: str, status: str, evidence: str) -> None:
        rows.append({"id": cid, "name": name, "rule_id": rule, "status": status, "evidence": evidence})

    def flag(rule: str, target: str, msg: str) -> None:
        result.findings.append(make_finding(rule, target, msg))

    st, hdr, body, cookies, final_url, err = fetch(https_origin + "/", True)
    https_ok = st > 0 and st < 400 and urlparse(final_url).scheme == "https"
    tls_error = bool(err) and bool(re.search(r"certificate|ssl|tls", err, re.I))

    http_url = f"http://{netloc}/"
    hres = fetch(http_url, False)
    hst, loc, hcookies = hres[0], hres[1].get("location", ""), hres[3]
    name_hr = "HTTPS and HTTP-to-HTTPS Redirect"
    if not https_ok:
        why = "TLS certificate or handshake error" if tls_error else (err or f"HTTP {st}")
        row("https_redirect", name_hr, "SIT001", "fail", f"HTTPS homepage could not be fetched ({why}).")
        if parsed.scheme == "https":
            flag("SIT001", url, f"HTTPS homepage could not be fetched ({why}).")
    elif hst == 0:
        row("https_redirect", name_hr, "SIT001", "pass", "Served over HTTPS; plain HTTP is not accepted.")
    elif 300 <= hst < 400 and urljoin(http_url, loc).startswith("https://"):
        row("https_redirect", name_hr, "SIT001", "pass", f"Served over HTTPS; plain HTTP redirects to HTTPS (HTTP {hst}).")
    elif 300 <= hst < 400:
        row("https_redirect", name_hr, "SIT001", "partial", f"Plain HTTP redirects (HTTP {hst}) but not directly to HTTPS.")
        flag("SIT001", http_url, "Plain HTTP does not redirect directly to HTTPS.")
    else:
        row("https_redirect", name_hr, "SIT001", "fail", f"Plain HTTP answers with HTTP {hst} instead of redirecting to HTTPS.")
        flag("SIT001", http_url, "Plain HTTP does not redirect to HTTPS.")
    for c in hcookies:
        if c not in cookies:
            cookies.append(c)

    if https_ok:
        row("tls_transport", "TLS Transport (HTTPS)", "SIT001", "pass", "Homepage delivered over HTTPS with a certificate the client trusts.")
    else:
        row("tls_transport", "TLS Transport (HTTPS)", "SIT001", "fail", "No successful HTTPS response from the homepage.")

    hsts = hdr.get("strict-transport-security", "")
    if not https_ok:
        row("hsts", "Strict-Transport-Security (HSTS)", "SIT002", "na", "Not evaluated: no HTTPS response.")
    elif not hsts:
        row("hsts", "Strict-Transport-Security (HSTS)", "SIT002", "fail", "HTTPS response omits Strict-Transport-Security.")
    else:
        m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else -1
        if age == 0:
            row("hsts", "Strict-Transport-Security (HSTS)", "SIT002", "fail", "Strict-Transport-Security has max-age=0, which disables HSTS.")
            flag("SIT002", url, "Strict-Transport-Security has max-age=0.")
        elif 0 < age < 15552000:
            row("hsts", "Strict-Transport-Security (HSTS)", "SIT002", "partial", "HSTS present but max-age is under 180 days.")
        else:
            row("hsts", "Strict-Transport-Security (HSTS)", "SIT002", "pass", "Strict-Transport-Security present.")

    csp = hdr.get("content-security-policy", "")
    if not csp:
        row("csp", "Content-Security-Policy", "SIT003", "fail", "Response omits Content-Security-Policy.")
    elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        row("csp", "Content-Security-Policy", "SIT003", "partial", "Content-Security-Policy permits unsafe-inline or unsafe-eval.")
    else:
        row("csp", "Content-Security-Policy", "SIT003", "pass", "Content-Security-Policy present without unsafe-inline or unsafe-eval.")

    if hdr.get("x-content-type-options", "").lower().strip() == "nosniff":
        row("nosniff", "X-Content-Type-Options", "SIT004", "pass", "X-Content-Type-Options: nosniff present.")
    else:
        row("nosniff", "X-Content-Type-Options", "SIT004", "fail", "Missing X-Content-Type-Options: nosniff.")

    if "x-frame-options" in hdr or "frame-ancestors" in csp.lower():
        row("framing", "Clickjacking Protection", "SIT004", "pass", "X-Frame-Options or CSP frame-ancestors present.")
    else:
        row("framing", "Clickjacking Protection", "SIT004", "fail", "Missing X-Frame-Options and CSP frame-ancestors.")

    rp = hdr.get("referrer-policy", "").lower().strip()
    if not rp:
        row("referrer_policy", "Referrer-Policy", "SIT015", "fail", "Response omits Referrer-Policy.")
        flag("SIT015", url, "Response omits Referrer-Policy header.")
    elif rp.split(",")[-1].strip() in ("unsafe-url", "no-referrer-when-downgrade"):
        row("referrer_policy", "Referrer-Policy", "SIT015", "partial", f"Referrer-Policy '{rp}' can leak full URLs to other sites.")
        flag("SIT015", url, f"Weak Referrer-Policy '{rp}'.")
    else:
        row("referrer_policy", "Referrer-Policy", "SIT015", "pass", f"Referrer-Policy: {rp}.")

    if not cookies:
        row("cookie_flags", "Cookie Flags", "SIT016", "na", "The landing responses set no cookies.")
    else:
        bad = []
        for c in cookies:
            miss = cookie_problems(c)
            if miss:
                bad.append((c.split("=", 1)[0].strip()[:40], miss))
        if bad:
            desc = "; ".join(f"{n} missing {'/'.join(m)}" for n, m in bad[:5])
            row("cookie_flags", "Cookie Flags", "SIT016", "fail", f"{len(bad)} of {len(cookies)} cookie(s) lack flags: {desc}.")
            flag("SIT016", url, f"Cookie(s) missing security flags: {desc}.")
        else:
            row("cookie_flags", "Cookie Flags", "SIT016", "pass", f"All {len(cookies)} cookie(s) set Secure, HttpOnly and SameSite.")

    sec_path = "/.well-known/security.txt"
    sst, _, sbody = fetch(https_origin + sec_path, True)[:3]
    if sst != 200:
        sst2, _, sbody2 = fetch(https_origin + "/security.txt", True)[:3]
        if sst2 == 200:
            sst, sbody, sec_path = sst2, sbody2, "/security.txt"
    if sst != 200:
        row("security_txt", "security.txt (RFC 9116)", "SIT007", "fail", f"No security.txt found (HTTP {sst}).")
    else:
        probs = security_txt_problems(sbody)
        if not probs:
            row("security_txt", "security.txt (RFC 9116)", "SIT007", "pass", "security.txt published with Contact and a valid Expires field.")
        else:
            status = "fail" if ("Contact" in probs[0] or "HTML" in probs[0]) else "partial"
            row("security_txt", "security.txt (RFC 9116)", "SIT007", status, "security.txt " + ", ".join(probs) + ".")
            flag("SIT007", https_origin + sec_path, "security.txt " + ", ".join(probs) + ".")

    lst, _, lbody = fetch(https_origin + "/llms.txt", True)[:3]
    llms = lbody if lst == 200 and not re.search(r"<html|<!doctype html", lbody[:500], re.I) else ""
    cards: list[tuple[str, dict]] = []
    for path in ("/.well-known/agent-card.json", "/.well-known/agent.json"):
        cst, _, cbody = fetch(https_origin + path, True)[:3]
        doc = _json(cst, cbody)
        if isinstance(doc, dict) and ("name" in doc or "url" in doc or "skills" in doc):
            cards.append((path, doc))
            break
    mcp_docs: list[tuple[str, Any]] = []
    for path in ("/.well-known/mcp.json", "/.well-known/mcp/server-card.json"):
        mst, _, mbody = fetch(https_origin + path, True)[:3]
        doc = _json(mst, mbody)
        if doc is not None:
            mcp_docs.append((https_origin + path, doc))
            break

    cleartext = [u.rstrip(".,;") for u in re.findall(r"http://[^\s)\]<>\"']+", llms) if _cleartext_remote(u.rstrip(".,;"))]
    card_cleartext: list[str] = []
    for _, card in cards:
        urls: list[str] = []
        _walk_urls(card, urls)
        card_cleartext += [u for u in urls if _cleartext_remote(u)]
    endpoints: list[str] = []
    for base, doc in mcp_docs:
        for ep in mcp_endpoints(doc, base):
            if ep not in endpoints:
                endpoints.append(ep)
    mcp_cleartext = [ep for ep in endpoints if _cleartext_remote(ep)]
    cname = "Cleartext HTTP Links in Agent Discovery Files"
    if cleartext or card_cleartext or mcp_cleartext:
        parts = []
        if cleartext:
            parts.append(f"llms.txt lists {len(cleartext)} http:// URL(s)")
        if card_cleartext:
            parts.append(f"agent card advertises {len(card_cleartext)} http:// URL(s)")
        if mcp_cleartext:
            parts.append(f"MCP manifest advertises {len(mcp_cleartext)} http:// endpoint(s)")
        row("cleartext_links", cname, "SIT017", "fail", "; ".join(parts) + ".")
        if cleartext:
            flag("SIT017", https_origin + "/llms.txt", f"llms.txt lists {len(cleartext)} cleartext http:// URL(s).")
        if card_cleartext:
            flag("A2A001", https_origin + cards[0][0], "Agent Card advertises a cleartext HTTP URL.")
        if mcp_cleartext:
            flag("MCP002", mcp_cleartext[0], "MCP manifest advertises an endpoint over plaintext HTTP.")
    elif not llms and not cards and not mcp_docs:
        row("cleartext_links", cname, "SIT017", "na", "No llms.txt, agent card or MCP manifest published.")
    else:
        row("cleartext_links", cname, "SIT017", "pass", "Agent discovery files advertise no cleartext http:// URLs.")

    mname = "MCP Endpoint Authentication"
    if not endpoints:
        row("mcp_endpoint_auth", mname, "MCP024", "na", "No MCP endpoint discovered.")
    else:
        worst = "pass"
        notes = []
        exposed = False
        for ep in endpoints[:3]:
            ok, _reason = validate_public_url(ep, resolve_dns=resolve_dns)
            if not ok:
                notes.append("a discovered endpoint is not a public URL and was not requested")
                continue
            est = fetch(ep, False)[0]
            no_auth_declared = mcp_declares_no_auth(mcp_docs[0][1])
            if est in (401, 403):
                notes.append(f"endpoint requires authentication (HTTP {est})")
            elif est == 0:
                notes.append("endpoint did not respond to a GET")
                if worst == "pass":
                    worst = "partial"
            elif no_auth_declared or est in (200, 400, 405, 406, 415):
                notes.append(f"endpoint answered an unauthenticated GET with HTTP {est} and no authentication challenge")
                worst = "fail"
                exposed = True
            else:
                notes.append(f"endpoint returned HTTP {est}")
                if worst == "pass":
                    worst = "partial"
            if _cleartext_remote(ep) and est not in (401, 403):
                notes.append("endpoint is served over plain HTTP")
                worst = "fail"
        if exposed:
            flag("MCP024", endpoints[0], "Discovered MCP endpoint is reachable without authentication.")
        row("mcp_endpoint_auth", mname, "MCP024", worst, "; ".join(notes) + ".")

    aname = "A2A Agent Card Authentication"
    if not cards:
        row("a2a_card_auth", aname, "A2A003", "na", "No A2A agent card published.")
    elif a2a_has_auth(cards[0][1]):
        row("a2a_card_auth", aname, "A2A003", "pass", "Agent card declares a security scheme.")
    else:
        row("a2a_card_auth", aname, "A2A003", "fail", "Agent card declares no security scheme, so it advertises an agent that can be called without authentication.")
        flag("A2A003", https_origin + cards[0][0], "Agent Card declares no authentication.")

    txt = doh(apex, "TXT")
    dm = doh("_dmarc." + apex, "TXT")
    if txt is None:
        row("spf", "SPF Record", "SIT010", "na", "DNS lookup unavailable.")
    else:
        spf = [a for a in _txt_answers(txt) if a.lower().startswith("v=spf1")]
        if not spf:
            row("spf", "SPF Record", "SIT010", "fail", f"No v=spf1 TXT record on {apex}.")
        elif len(spf) > 1:
            row("spf", "SPF Record", "SIT010", "partial", f"{len(spf)} SPF records on {apex}; SPF allows only one.")
            flag("SIT010", url, f"Multiple SPF records on {apex}.")
        elif any("+all" in s.lower() for s in spf):
            row("spf", "SPF Record", "SIT010", "fail", f"SPF record on {apex} uses +all, which allows any sender.")
            flag("SIT010", url, f"Permissive SPF +all detected on {apex}.")
        elif not re.search(r"[-~]all", spf[0].lower()):
            row("spf", "SPF Record", "SIT010", "partial", f"SPF record on {apex} has no -all or ~all.")
        else:
            row("spf", "SPF Record", "SIT010", "pass", f"SPF record published on {apex}.")
    if dm is None:
        row("dmarc", "DMARC Policy", "SIT011", "na", "DNS lookup unavailable.")
    else:
        recs = [a for a in _txt_answers(dm) if a.lower().startswith("v=dmarc1")]
        if not recs:
            row("dmarc", "DMARC Policy", "SIT011", "fail", f"No v=DMARC1 TXT record at _dmarc.{apex}.")
        elif any(re.search(r"\bp\s*=\s*(quarantine|reject)", s.lower()) for s in recs):
            row("dmarc", "DMARC Policy", "SIT011", "pass", "DMARC policy is enforced (quarantine or reject).")
        else:
            row("dmarc", "DMARC Policy", "SIT011", "partial", "DMARC record present with p=none (monitoring only).")
    if txt is None and dm is None:
        row("dnssec", "DNSSEC Validation", "SIT013", "na", "DNS lookup unavailable.")
    elif bool((txt or {}).get("AD") or (dm or {}).get("AD")):
        row("dnssec", "DNSSEC Validation", "SIT013", "pass", "DNSSEC validated (AD flag set) via DNS-over-HTTPS.")
    else:
        row("dnssec", "DNSSEC Validation", "SIT013", "partial", f"DNSSEC not signed or not validated (AD=0) for {apex}.")
    return rows


def exposure_score(rows: list[dict[str, Any]]) -> "int | None":
    scored = [r for r in rows if r["status"] in ("pass", "partial", "fail")]
    if not scored:
        return None
    pts = sum(1.0 if r["status"] == "pass" else 0.5 if r["status"] == "partial" else 0.0 for r in scored)
    return int(round(100 * pts / len(scored)))
