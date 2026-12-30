"""RemMap built-in MCP stdio server (JSON-RPC 2.0, zero external dependencies).

Run with:
    remmap mcp
    uvx remmap mcp
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import sqlite3
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, TextIO

from remmap import __version__
from remmap.git_diff import filter_result_to_changed_files, get_changed_files
from remmap.rules import RULES
from remmap.snippet import scan_snippet
from remmap.frameworks import crosswalk_for_context, lookup_framework
from remmap.models import Severity
from remmap.doctor import run_doctor
from remmap.runtime import audit_runtime as run_runtime_audit
from remmap.scanners.auto import scan_auto
from remmap.scanners.optimize import scan_optimize_with_metrics
from remmap.watch import default_watch_config_path, load_watch_config
from remmap.watch_logs import scrub_obj
from remmap.scanners.common import validate_public_url
from remmap.scanners.site import _SafeRedirectHandler, scan_site

PROTOCOL_VERSION = "2024-11-05"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
REMMAP_THREATS_URL = "https://remmap.com/threats.json"

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_QUERY_TTL_SECONDS = 6 * 3600
_FEED_TTL_SECONDS = 12 * 3600

HttpGetter = Callable[[str], tuple[int, str]]


def _ssl_context() -> ssl.SSLContext:
    """Create a strictly verified SSLContext, falling back to system CA bundle on macOS if needed."""
    ctx = ssl.create_default_context()
    paths = ssl.get_default_verify_paths()
    if not paths.cafile and not paths.capath:
        for candidate in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
            if os.path.exists(candidate):
                ctx.load_verify_locations(cafile=candidate)
                break
    return ctx


def _default_http_get(url: str, timeout: float = 8.0) -> tuple[int, str]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"RemMap/{__version__} (+https://remmap.com)",
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
            body = resp.read(4 * 1024 * 1024).decode("utf-8", errors="replace")
            return resp.status, body
    except urllib.error.HTTPError as exc:
        body = exc.read(65536).decode("utf-8", errors="replace") if exc.fp else ""
        return exc.code, body


class TriageCache:
    """Lightweight SQLite cache for CVE triage and public threat feeds."""

    def __init__(self, cache_dir: str | Path | None = None) -> None:
        base = Path(
            cache_dir
            or os.environ.get("REMMAP_CACHE_DIR")
            or (Path.home() / ".cache" / "remmap")
        )
        base.mkdir(parents=True, exist_ok=True)
        self.db_path = base / "triage.db"
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cache (
                    key TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            conn.commit()

    def get(self, key: str, ttl: float) -> Any | None:
        now = time.time()
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT payload, updated_at FROM cache WHERE key = ?", (key,)
            ).fetchone()
        if not row:
            return None
        payload_s, updated_at = row
        if now - float(updated_at) > ttl:
            return None
        try:
            return json.loads(payload_s)
        except json.JSONDecodeError:
            return None

    def get_stale(self, key: str) -> Any | None:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT payload FROM cache WHERE key = ?", (key,)
            ).fetchone()
        if not row:
            return None
        try:
            return json.loads(row[0])
        except json.JSONDecodeError:
            return None

    def set(self, key: str, value: Any) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO cache (key, payload, updated_at) VALUES (?, ?, ?)",
                (key, json.dumps(value), time.time()),
            )
            conn.commit()


def _fetch_json_cached(
    cache: TriageCache,
    cache_key: str,
    url: str,
    ttl: float,
    refresh: bool,
    http_get: HttpGetter,
) -> tuple[Any | None, str | None, bool]:
    """Return (data, error_note, from_cache)."""
    if not refresh:
        cached = cache.get(cache_key, ttl)
        if cached is not None:
            return cached, None, True
    try:
        status, body = http_get(url)
        if status == 200 and body:
            parsed = json.loads(body)
            cache.set(cache_key, parsed)
            return parsed, None, False
        stale = cache.get_stale(cache_key)
        if stale is not None:
            return stale, f"upstream HTTP {status}; served stale cache", True
        return None, f"upstream HTTP {status}", False
    except Exception as exc:
        stale = cache.get_stale(cache_key)
        if stale is not None:
            return stale, f"upstream error ({exc}); served stale cache", True
        return None, str(exc), False


def _extract_nvd(data: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(data, dict):
        return {}
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        return {"found": False}
    cve = vulns[0].get("cve") or {}
    cve_id = cve.get("id", "")
    descriptions = cve.get("descriptions") or []
    desc = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
    if not desc and descriptions:
        desc = descriptions[0].get("value", "")

    metrics = cve.get("metrics") or {}
    cvss_score: float | None = None
    cvss_severity: str | None = None
    cvss_vector: str | None = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key)
        if isinstance(arr, list) and arr:
            cd = arr[0].get("cvssData") or {}
            cvss_score = cd.get("baseScore")
            cvss_severity = cd.get("baseSeverity") or arr[0].get("baseSeverity")
            cvss_vector = cd.get("vectorString")
            break

    cwes: list[str] = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            val = d.get("value", "")
            if val.startswith("CWE-"):
                cwes.append(val)

    refs = [r.get("url") for r in (cve.get("references") or [])[:5] if r.get("url")]
    return {
        "found": True,
        "cve_id": cve_id,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "description": desc[:600],
        "cvss_score": cvss_score,
        "cvss_severity": cvss_severity,
        "cvss_vector": cvss_vector,
        "cwes": sorted(set(cwes)),
        "references": refs,
        "total_results": data.get("totalResults", len(vulns)),
    }


def _extract_epss(data: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(data, dict):
        return {}
    rows = data.get("data") or []
    if not rows:
        return {"found": False}
    row = rows[0]
    try:
        score = float(row.get("epss", 0.0))
        percentile = float(row.get("percentile", 0.0))
    except (TypeError, ValueError):
        score, percentile = 0.0, 0.0
    return {
        "found": True,
        "epss": round(score, 5),
        "percentile": round(percentile, 5),
        "date": row.get("date"),
    }


def _match_kev(kev_data: dict[str, Any] | None, query: str, is_cve: bool) -> dict[str, Any]:
    if not isinstance(kev_data, dict):
        return {"in_kev": False}
    vulns = kev_data.get("vulnerabilities") or []
    ql = query.lower()
    if is_cve:
        qu = query.upper()
        for v in vulns:
            if str(v.get("cveID", "")).upper() == qu:
                return {
                    "in_kev": True,
                    "vendor_project": v.get("vendorProject"),
                    "product": v.get("product"),
                    "date_added": v.get("dateAdded"),
                    "due_date": v.get("dueDate"),
                    "known_ransomware": v.get("knownRansomwareCampaignUse"),
                    "required_action": v.get("requiredAction"),
                }
        return {"in_kev": False}

    matches = []
    for v in vulns:
        hay = " ".join(
            str(v.get(k, ""))
            for k in ("cveID", "vendorProject", "product", "vulnerabilityName", "shortDescription")
        ).lower()
        if ql in hay:
            matches.append(
                {
                    "cve_id": v.get("cveID"),
                    "product": v.get("product"),
                    "vulnerability_name": v.get("vulnerabilityName"),
                    "date_added": v.get("dateAdded"),
                    "known_ransomware": v.get("knownRansomwareCampaignUse"),
                }
            )
            if len(matches) >= 5:
                break
    return {"in_kev": bool(matches), "matches": matches}


def _match_remmap_threats(feed: dict[str, Any] | None, query: str, is_cve: bool) -> dict[str, Any]:
    if not isinstance(feed, dict):
        return {"matched": False, "advisories": []}
    advisories = feed.get("advisories") or []
    ql = query.lower()
    qu = query.upper()
    hits = []
    for adv in advisories:
        adv_id = str(adv.get("id", ""))
        aliases = [str(a) for a in (adv.get("aliases") or [])]
        if is_cve:
            if adv_id.upper() == qu or any(a.upper() == qu for a in aliases):
                hits.append(adv)
        else:
            hay = " ".join(
                [
                    adv_id,
                    " ".join(aliases),
                    str(adv.get("title", "")),
                    str(adv.get("package", "")),
                    str(adv.get("summary", "")),
                    str(adv.get("category", "")),
                ]
            ).lower()
            if ql in hay:
                hits.append(adv)
        if len(hits) >= 5:
            break

    compact = [
        {
            "id": h.get("id"),
            "aliases": h.get("aliases", [])[:3],
            "title": str(h.get("title", ""))[:200],
            "severity": h.get("severity"),
            "package": h.get("package"),
            "published_at": h.get("published_at"),
            "url": h.get("url") or h.get("source_url"),
        }
        for h in hits
    ]
    return {
        "matched": bool(compact),
        "feed_total_advisories": feed.get("total_advisories"),
        "advisories": compact,
    }


def _compute_priority(
    nvd: dict[str, Any],
    epss: dict[str, Any],
    kev: dict[str, Any],
    remmap_feed: dict[str, Any],
) -> tuple[str, list[str]]:
    reasons: list[str] = []
    cvss = nvd.get("cvss_score")
    epss_score = epss.get("epss")
    in_kev = bool(kev.get("in_kev"))
    feed_sevs = {str(a.get("severity", "")).lower() for a in remmap_feed.get("advisories", [])}

    if in_kev:
        reasons.append("Listed in CISA Known Exploited Vulnerabilities (KEV) catalog")
    if isinstance(cvss, (int, float)) and cvss >= 9.0:
        reasons.append(f"CVSS score {cvss} (>= 9.0 critical)")
    if isinstance(epss_score, (int, float)) and epss_score >= 0.5:
        reasons.append(f"High exploitation probability (EPSS {epss_score:.2%})")
    if "critical" in feed_sevs:
        reasons.append("Matched critical advisory in RemMap AI/MCP Threat Feed")

    if in_kev or (isinstance(cvss, (int, float)) and cvss >= 9.0) or (isinstance(epss_score, (int, float)) and epss_score >= 0.5) or "critical" in feed_sevs:
        return "CRITICAL", reasons

    if isinstance(cvss, (int, float)) and cvss >= 7.0:
        reasons.append(f"CVSS score {cvss} (>= 7.0 high)")
    if isinstance(epss_score, (int, float)) and epss_score >= 0.1:
        reasons.append(f"Elevated exploitation probability (EPSS {epss_score:.2%})")
    if "high" in feed_sevs:
        reasons.append("Matched high-severity advisory in RemMap AI/MCP Threat Feed")

    if (isinstance(cvss, (int, float)) and cvss >= 7.0) or (isinstance(epss_score, (int, float)) and epss_score >= 0.1) or "high" in feed_sevs:
        return "HIGH", reasons

    if (isinstance(cvss, (int, float)) and cvss >= 4.0) or (isinstance(epss_score, (int, float)) and epss_score >= 0.02) or "medium" in feed_sevs:
        reasons.append("Moderate CVSS/EPSS or medium-severity advisory match")
        return "MEDIUM", reasons

    reasons.append("No critical/high exploitation or CVSS signals found")
    return "LOW", reasons


def _build_remediation(
    priority: str,
    kev: dict[str, Any],
    crosswalk: dict[str, list[str]],
    is_cve: bool,
    query: str,
) -> list[str]:
    steps: list[str] = []
    if kev.get("in_kev") and kev.get("required_action"):
        steps.append(f"CISA KEV required action: {kev['required_action']}")
    elif priority in ("CRITICAL", "HIGH"):
        steps.append(f"Prioritize patching or compensating controls immediately for {query}.")
    else:
        steps.append(f"Track {query} in normal patch cycle and verify affected package versions.")

    if crosswalk.get("remmap_rules"):
        rules_s = ", ".join(crosswalk["remmap_rules"][:6])
        steps.append(f"Run 'remmap scan .' locally or in CI to check related static rules ({rules_s}).")
    if not is_cve:
        steps.append("Inspect MCP tool permissions, sandbox isolation, and pinned package versions across agent configs.")
    return steps


def triage_advisory(
    query: str,
    refresh: bool = False,
    *,
    http_get: HttpGetter | None = None,
    cache_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Correlate a CVE ID or AI/MCP keyword across NVD, EPSS, CISA KEV, RemMap Threat Feed, and ATLAS/OWASP."""
    q = query.strip()
    if not q:
        return {"error": "query must be a non-empty CVE ID or AI/MCP keyword."}

    getter = http_get or _default_http_get
    cache = TriageCache(cache_dir=cache_dir)
    is_cve = bool(_CVE_RE.match(q))
    norm_q = q.upper() if is_cve else q.lower()

    nvd_url = (
        f"{NVD_API_URL}?cveId={urllib.parse.quote(norm_q)}"
        if is_cve
        else f"{NVD_API_URL}?keywordSearch={urllib.parse.quote(q)}&resultsPerPage=5"
    )
    epss_url = f"{EPSS_API_URL}?cve={urllib.parse.quote(norm_q)}" if is_cve else None

    source_notes: dict[str, str] = {}
    cache_hits: dict[str, bool] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        fut_nvd = pool.submit(_fetch_json_cached, cache, f"nvd:{norm_q}", nvd_url, _QUERY_TTL_SECONDS, refresh, getter)
        fut_epss = (
            pool.submit(_fetch_json_cached, cache, f"epss:{norm_q}", epss_url, _QUERY_TTL_SECONDS, refresh, getter)
            if epss_url
            else None
        )
        fut_kev = pool.submit(_fetch_json_cached, cache, "feed:cisa_kev", CISA_KEV_URL, _FEED_TTL_SECONDS, refresh, getter)
        fut_remmap = pool.submit(_fetch_json_cached, cache, "feed:remmap_threats", REMMAP_THREATS_URL, _FEED_TTL_SECONDS, refresh, getter)

        nvd_raw, nvd_err, nvd_cached = fut_nvd.result()
        epss_raw, epss_err, epss_cached = fut_epss.result() if fut_epss else (None, None, False)
        kev_raw, kev_err, kev_cached = fut_kev.result()
        remmap_raw, remmap_err, remmap_cached = fut_remmap.result()

    if nvd_err:
        source_notes["nvd"] = nvd_err
    if epss_err:
        source_notes["epss"] = epss_err
    if kev_err:
        source_notes["cisa_kev"] = kev_err
    if remmap_err:
        source_notes["remmap_threats"] = remmap_err

    cache_hits = {
        "nvd": nvd_cached,
        "epss": epss_cached,
        "cisa_kev": kev_cached,
        "remmap_threats": remmap_cached,
    }

    nvd = _extract_nvd(nvd_raw)
    epss = _extract_epss(epss_raw)
    kev = _match_kev(kev_raw, q, is_cve)
    remmap_feed = _match_remmap_threats(remmap_raw, q, is_cve)

    context_text = " ".join(
        [
            q,
            str(nvd.get("description", "")),
            " ".join(str(a.get("title", "")) for a in remmap_feed.get("advisories", [])),
        ]
    )
    crosswalk = crosswalk_for_context(cwes=nvd.get("cwes", []), text=context_text)
    priority, reasons = _compute_priority(nvd, epss, kev, remmap_feed)
    remediation = _build_remediation(priority, kev, crosswalk, is_cve, q)

    return {
        "query": q,
        "query_type": "cve" if is_cve else "keyword",
        "priority": priority,
        "priority_reasons": reasons,
        "nvd": nvd,
        "epss": epss,
        "cisa_kev": kev,
        "remmap_threat_feed": remmap_feed,
        "framework_crosswalk": crosswalk,
        "remediation": remediation,
        "cache_hits": cache_hits,
        "source_notes": source_notes,
    }


def scan_repo_tool(path: str, min_severity: str = "medium") -> dict[str, Any]:
    """Run RemMap's full static scanner on a local file or directory."""
    try:
        threshold = Severity(min_severity.lower())
    except ValueError:
        return {"error": f"Invalid min_severity '{min_severity}'. Use critical, high, medium, low, or info."}

    res = scan_auto(path)
    filtered = [f for f in res.findings if f.severity.rank >= threshold.rank]
    filtered.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.line))

    return {
        "target": res.target,
        "files_scanned": res.files_scanned,
        "scanners_run": res.scanners_run,
        "min_severity": threshold.value,
        "summary": res.summary(),
        "filtered_count": len(filtered),
        "findings": [
            scrub_obj({
                "rule_id": f.rule_id,
                "scanner": f.scanner,
                "severity": f.severity.value,
                "title": f.title,
                "target": f.target,
                "line": f.line,
                "message": f.message,
                "remediation": f.remediation,
                "owasp_agentic": list(f.owasp_agentic),
                "owasp_mcp": list(f.owasp_mcp),
                "mitre_atlas": list(f.mitre_atlas),
                "cwe": list(f.cwe),
            })
            for f in filtered[:50]
        ],
        "errors": res.errors,
    }


def _safe_probe_fetch(url: str) -> tuple[int, dict[str, str], str]:
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"RemMap/{__version__} (+https://remmap.com)"},
        method="GET",
    )
    try:
        with opener.open(req, timeout=8) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(32768).decode("utf-8", errors="replace")
            return resp.status, headers, body
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return exc.code, headers, ""


def audit_site_tool(
    url: str,
    *,
    fetcher: Callable[[str], tuple[int, dict[str, str], str]] | None = None,
    resolve_dns: bool = True,
) -> dict[str, Any]:
    """Audit a public URL for agent discovery endpoints and security headers with strict SSRF blocking."""
    target = url.strip()
    if "://" not in target:
        target = f"https://{target}"

    ok, reason = validate_public_url(target, resolve_dns=resolve_dns)
    if not ok:
        return {
            "url": target,
            "blocked": True,
            "error": f"Blocked target URL: {reason}",
            "discovery": {},
            "findings": [],
        }

    fetch = fetcher or _safe_probe_fetch
    scan_res = scan_site(target, fetcher=fetch, resolve_dns=resolve_dns)

    parsed = urllib.parse.urlparse(target)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    discovery_paths = [
        "/llms.txt",
        "/.well-known/agent.json",
        "/.well-known/mcp.json",
        "/robots.txt",
    ]
    discovery: dict[str, dict[str, Any]] = {}
    for ep in discovery_paths:
        ep_url = f"{origin}{ep}"
        try:
            st, _hdrs, body = fetch(ep_url)
            discovery[ep] = {
                "status": st,
                "present": st == 200 and bool(body.strip()),
                "bytes": len(body.encode("utf-8")),
            }
        except Exception as exc:
            discovery[ep] = {"status": None, "present": False, "error": str(exc)}

    return {
        "url": target,
        "blocked": False,
        "discovery": discovery,
        "summary": scan_res.summary(),
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "title": f.title,
                "message": f.message,
                "remediation": f.remediation,
            }
            for f in scan_res.findings
        ],
        "errors": scan_res.errors,
    }


MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "triage_advisory",
        "description": (
            "Correlate a CVE ID (e.g. CVE-2024-3094) or AI/MCP keyword across NVD API 2.0, "
            "FIRST EPSS, CISA KEV, RemMap AI/MCP Threat Feed, and MITRE ATLAS / OWASP Agentic & MCP "
            "Top 10 crosswalk with local SQLite caching. Zero API keys required."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "CVE ID (e.g. CVE-2024-3094) or AI/MCP security keyword.",
                },
                "refresh": {
                    "type": "boolean",
                    "description": "Bypass local SQLite cache and fetch fresh upstream data (default: false).",
                    "default": False,
                },
            },
            "required": ["query"],
        },
    },
    {
        "name": "scan_repo",
        "description": (
            "Run RemMap's unified static security scanner (MCP, Code-Mode, AI skills, ML models, "
            "Snowflake, OpenAPI, traces, infra, SBOM/licenses, network/firewall/BGP, DMARC) on a local file or directory."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Local file or directory path to scan.",
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                    "description": "Minimum severity to include in findings (default: medium).",
                    "default": "medium",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "audit_site",
        "description": (
            "Audit a public HTTP/HTTPS site for agent-readiness discovery (/llms.txt, "
            "/.well-known/agent.json, /.well-known/mcp.json, /robots.txt) and security headers "
            "with strict SSRF, private-IP, localhost, and Tailscale blocking."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Public http(s) URL or domain to audit.",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "map_framework",
        "description": (
            "Fast offline lookup across MITRE ATLAS, OWASP Agentic Top 10, OWASP MCP Top 10, "
            "OWASP LLM Top 10, and matching RemMap static scanner rules."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Framework ID (e.g. ASI02, MCP05, AML.T0051, CWE-94) or security topic keyword.",
                },
            },
            "required": ["query"],
        },
    },
    {
        "name": "optimize_repo",
        "description": "Audit MCP tool schemas, instruction prompts, cache prefixes, and agent loop bounds.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "path": {"type": "string", "description": "Local file or directory to analyze."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "doctor_check",
        "description": "Run read-only RemMap doctor discovery across repo, local harness configs, and localhost runtimes.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "path": {"type": "string", "description": "Repository path (default: .).", "default": "."},
                "offline": {"type": "boolean", "description": "Skip localhost runtime HTTP probes.", "default": True},
                "include_user_harnesses": {
                    "type": "boolean",
                    "description": "Opt in to scanning user home harness configs. Off by default so MCP output stays inside the requested repo.",
                    "default": False,
                },
            },
        },
    },
    {
        "name": "audit_runtime",
        "description": "Measure local hardware and audit localhost Ollama/llama.cpp/vLLM security and memory headroom.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "offline": {"type": "boolean", "description": "Skip localhost HTTP probes.", "default": False},
            },
        },
    },
    {
        "name": "watch_status",
        "description": "Return current RemMap Watch configuration, enabled AI event categories, and local OCSF output path.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {},
        },
    },
    {
        "name": "explain_rule",
        "description": "Explain a RemMap security or optimization rule by ID, returning description, remediation guidance, OWASP/ATLAS/CWE mappings, and inline suppression syntax.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rule_id": {
                    "type": "string",
                    "description": "RemMap rule ID (e.g. MCP001, SKL002, INF001, SNW001).",
                },
            },
            "required": ["rule_id"],
        },
    },
    {
        "name": "scan_diff",
        "description": "Scan only git-changed or staged files in a local repository path for fast PR and pre-commit security reviews.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to a local git repository (default: current directory).",
                },
                "base_ref": {
                    "type": "string",
                    "description": "Optional git base ref to diff against (e.g. main, HEAD~1). Defaults to working tree vs HEAD.",
                },
                "staged": {
                    "type": "boolean",
                    "description": "If true, scan only git-staged files (default: false).",
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                    "description": "Minimum severity to include (default: medium).",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "scan_snippet",
        "description": "Scan an untrusted file or text snippet (e.g. SKILL.md, mcp.json, .cursorrules, Dockerfile, GitHub Actions workflow) in memory before writing it to disk.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {
                    "type": "string",
                    "description": "Raw file text to scan.",
                },
                "filename": {
                    "type": "string",
                    "description": "Virtual relative filename used for scanner auto-detection (e.g. SKILL.md, mcp.json, .github/workflows/ci.yml, Dockerfile).",
                },
                "subcommand": {
                    "type": "string",
                    "enum": ["scan", "mcp", "skill", "infra", "api", "a2a", "gateway", "guardrails", "snowflake", "trace", "optimize", "sbom", "network", "dmarc"],
                    "description": "Scanner to run (default: scan for auto-detection).",
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                    "description": "Minimum severity to include (default: low).",
                },
            },
            "required": ["content", "filename"],
        },
    },
    {
        "name": "list_modules",
        "description": "List all RemMap flagship modules, their scanners, rule counts, and preset profiles.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "compliance_report",
        "description": "Generate a 7-framework compliance crosswalk (OWASP Agentic/MCP, NIST AI RMF, SOC 2, ISO 27001, EU AI Act, EU CRA) for a local repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local file or directory to audit."},
                "framework": {"type": "string", "default": "all", "description": "Framework filter or 'all'."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "redteam_scan",
        "description": "Run offline deterministic AI red-team probes (prompt injection, tool poisoning, hidden Unicode, exfiltration, A2A escalation) with 0-100 resilience score.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local file or directory to probe."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "audit_ai_security",
        "description": "Run Wave 3 deep AI-security scanners (mcp_auth, xmcp, mcp_conformance, mcp_monitor, a2a, skill, mcp, model, trace). Offline by default; live checks enforce strict SSRF/private-IP/Tailscale blocking.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["mcp_auth", "xmcp", "mcp_conformance", "mcp_monitor", "a2a", "skill", "mcp", "model", "trace"],
                    "description": "Which AI-security scanner to run.",
                },
                "target": {"type": "string", "description": "Local path or (when live=true) public HTTPS URL."},
                "live": {"type": "boolean", "default": False, "description": "Enable SSRF-protected live check for mcp_auth, xmcp, mcp_conformance, mcp_monitor, or a2a."},
            },
            "required": ["mode", "target"],
        },
    },
    {
        "name": "guard_check",
        "description": "Inspect and sanitize untrusted LLM prompts or tool outputs using deterministic local runtime guardrails (RG-INJ/EXF/STR/OBF/CLS).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Prompt or tool-output text to inspect and sanitize."},
                "context": {"type": "string", "enum": ["prompt", "tool_output"], "default": "prompt"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "audit_network",
        "description": "Run Wave 2 deep network security scanners (netconfig, bgp, firewall, dns, dmarc, dnssec, tls, rpki). Offline by default; live checks enforce strict SSRF/private-IP/Tailscale blocking.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["netconfig", "bgp", "firewall", "dns", "dmarc", "dnssec", "tls", "rpki"],
                    "description": "Network scanner mode to run.",
                },
                "target": {"type": "string", "description": "File/directory path (offline) or public domain/host/prefix (when live=true)."},
                "live": {"type": "boolean", "default": False, "description": "Enable SSRF-protected live check for dns, dnssec, tls, or rpki."},
                "asn": {"type": "string", "description": "Origin ASN (e.g. AS13335) when mode='rpki' and live=true."},
                "resolver": {"type": "string", "description": "Optional HTTPS DoH resolver URL when mode='dnssec' and live=true."},
            },
            "required": ["mode", "target"],
        },
    },
    {
        "name": "threat_feed",
        "description": "Query the public RemMap AI & MCP Security Threat Feed (url, list, check, or stix) with strict HTTPS and SSRF/private-IP blocking.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["url", "list", "check", "stix"], "default": "url", "description": "Action: 'url' (offline), 'list', 'check', or 'stix'."},
                "format": {"type": "string", "enum": ["json", "atom", "rss", "jsonfeed", "stix", "opml"], "default": "json"},
                "severity": {"type": "string", "description": "Optional exact severity filter."},
                "min_severity": {"type": "string", "description": "Optional minimum severity filter."},
                "package": {"type": "string", "description": "Optional package or title substring filter."},
                "kev": {"type": "boolean", "default": False, "description": "Only known exploited advisories."},
                "window": {"type": "string", "enum": ["15d", "30d", "30plus", "60plus", "all"], "description": "Optional time window."},
                "base": {"type": "string", "default": "https://remmap.com", "description": "HTTPS feed base URL (SSRF/private-IP blocked)."},
            },
        },
    },
    {
        "name": "siem_config",
        "description": "Generate ready-to-drop local-only SIEM ingestion configs (Splunk, Elastic, Sentinel, Wazuh, QRadar, Datadog) and list native RemMap SIEM packs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "platform": {
                    "type": "string",
                    "enum": ["splunk", "elastic", "sentinel", "wazuh", "qradar", "datadog", "list"],
                    "default": "list",
                    "description": "Target SIEM platform or 'list' to see all supported platforms and native pack repos.",
                },
                "log_path": {
                    "type": "string",
                    "description": "Optional local log file path for the host SIEM agent to tail.",
                },
                "event_format": {
                    "type": "string",
                    "enum": ["jsonl", "ocsf", "ecs", "cef", "leef"],
                    "description": "Optional override for the RemMap event format.",
                },
            },
        },
    },
    {
        "name": "audit_site_agent_readiness",
        "description": "Audit llms.txt / llms-full.txt (LLMS001-LLMS026) and Schema.org / JSON-LD structured metadata (SCH001-SCH029) offline or via SSRF-safe live URL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Local file/directory path or public https:// URL (when live=true)."},
                "kind": {"type": "string", "enum": ["llms", "schema", "both"], "default": "both"},
                "live": {"type": "boolean", "default": False, "description": "Perform SSRF-safe live URL fetch (blocks private IPs & Tailscale CGNAT)."},
            },
            "required": ["target"],
        },
    },
    {
        "name": "audit_crawl_log",
        "description": "Analyze web/CDN access logs (Nginx, Apache, CloudFront, Cloudflare) for AI crawler attribution, spoofed bots, and robots.txt violations (ACL001-ACL021).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to access log file or directory."},
                "robots_path": {"type": "string", "description": "Optional robots.txt path."},
                "llms_path": {"type": "string", "description": "Optional llms.txt path."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "audit_telemetry",
        "description": "Audit OpenTelemetry GenAI / agent telemetry configs and JSONL logs for PII, secrets, and missing redaction (TL000-TL108).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to telemetry config, JSONL log, or directory."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "triage_snapshot",
        "description": "Safe read-only first-responder cyber triage snapshot validator (TRI001-TRI018) or incident checklist lookup.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to read-only triage snapshot directory."},
                "checklist": {"type": "string", "description": "Optional checklist name (list, linux, macos, windows, cloud, ai-agent)."},
                "ioc_paths": {"type": "array", "items": {"type": "string"}, "description": "Optional CSV/STIX IOC files."},
            },
        },
    },
    {
        "name": "cra_and_packs",
        "description": "EU CRA Article 14 triage/deadline clock/ENISA drafts, multi-framework regulatory citation audit (crosswalk), and bundled security packs (Semgrep, OPA, Nuclei, Promptfoo, .remmap.toml profiles).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["cra_triage", "cra_clock", "cra_draft", "crosswalk_citations", "crosswalk_drift", "crosswalk_lookup", "packs_list", "packs_show", "packs_profile"],
                    "default": "packs_list",
                },
                "kind": {"type": "string", "enum": ["vulnerability", "vuln", "incident"], "default": "vulnerability"},
                "aware_at": {"type": "string", "description": "ISO-8601 UTC timestamp for CRA clock/draft."},
                "cve": {"type": "string", "description": "Optional CVE ID."},
                "actively_exploited": {"type": "boolean"},
                "query": {"type": "string", "description": "Crosswalk query or pack/profile name."},
            },
        },
    },
    {
        "name": "audit_deps",
        "description": "Audit package manifests, lockfiles, and registry configs (npm, Python, Rust, Go) for install-script malware, dependency confusion, typosquatting, integrity hashes, credential leaks (redacted), AI/MCP SDK floors, and optional passive OSV.dev CVE lookups (DEP001-DEP016).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Local repository or file path to audit (default: '.').",
                },
                "live": {
                    "type": "boolean",
                    "description": "Enable opt-in passive HTTPS OSV.dev CVE lookup for resolved dependencies (default: false).",
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                    "description": "Minimum severity to include in results (default: low).",
                },
            },
        },
    },
    {
        "name": "scan_agents",
        "description": (
            "Auto-discover AI agent, MCP, and skill configurations across the local user environment "
            "(Claude Desktop, Claude Code, Cursor, VS Code/Copilot, Windsurf, Cline, Continue, Zed, "
            "Gemini CLI, Codex, OpenCode) and a target repository, then audit them offline with "
            "home-relative ('~') paths and automatic secret redaction."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Local repository path to include in discovery (default: '.').",
                },
                "include_user": {
                    "type": "boolean",
                    "description": "Include user-level home agent/MCP/skill configs (default: true).",
                    "default": True,
                },
                "list_only": {
                    "type": "boolean",
                    "description": "List discovered configuration paths only without running security scanners (default: false).",
                    "default": False,
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                    "description": "Minimum severity to include in findings (default: medium).",
                    "default": "medium",
                },
            },
        },
    },
    {
        "name": "assist_findings",
        "description": (
            "Opt-in Bring-Your-Own-Model (BYOM) assistant: scan a local repository with RemMap and run "
            "advisory triage, explain/fix, or read-only expand analysis using a user-configured "
            "OpenAI-compatible endpoint (Ollama, LM Studio, llama.cpp, vLLM, or custom). Off unless invoked."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Local repository path to scan.",
                },
                "mode": {
                    "type": "string",
                    "description": "Mode(s): triage, explain, expand, comma-separated, or all (default: triage).",
                    "default": "triage",
                },
                "provider": {
                    "type": "string",
                    "description": "Preset: ollama, lmstudio, llamacpp, vllm, openai, or custom.",
                    "default": "ollama",
                },
                "base_url": {
                    "type": "string",
                    "description": "Optional OpenAI-compatible base URL override.",
                },
                "model": {
                    "type": "string",
                    "description": "Model name to invoke on the endpoint.",
                },
                "api_key_env": {
                    "type": "string",
                    "description": "Optional environment variable name holding the API key (never pass a raw key).",
                },
                "max_findings": {
                    "type": "integer",
                    "description": "Maximum findings to analyze (default: 20).",
                    "default": 20,
                },
            },
            "required": ["path", "model"],
        },
    },
    {
        "name": "preview_fixes",
        "description": (
            "Preview safe, deterministic auto-remediation diffs (strictly dry-run; never modifies files). "
            "Optionally filter by rule IDs (e.g. MCP002, MCP029, CI004, CTR001) or list all supported auto-fix rules."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Local file or directory path to inspect (default: '.').",
                    "default": ".",
                },
                "rules": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional rule IDs or FIX-* IDs to limit fixes (e.g. ['MCP002', 'MCP029']).",
                },
                "optimize_mcp": {
                    "type": "boolean",
                    "description": "Also preview deterministic MCP tool schema minification (default: false).",
                    "default": False,
                },
                "list_rules": {
                    "type": "boolean",
                    "description": "Return the list of supported deterministic auto-fix rules instead of scanning (default: false).",
                    "default": False,
                },
            },
        },
    },
]


def _dispatch_tool(name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    if name == "preview_fixes":
        from remmap.fixer import list_fixable_rules, run_fix

        if bool(arguments.get("list_rules", False)):
            return {"rules": list_fixable_rules()}, False
        target = str(arguments.get("path", ".") or ".").strip()
        raw_rules = arguments.get("rules")
        rules_list = [str(r) for r in raw_rules] if isinstance(raw_rules, list) else None
        rep = run_fix(
            target,
            apply=False,
            optimize_mcp=bool(arguments.get("optimize_mcp", False)),
            rules=rules_list,
        )
        return rep.to_dict(), bool(rep.errors)

    if name == "triage_advisory":
        query = str(arguments.get("query", "")).strip()
        if not query:
            return {"error": "Missing required argument: query"}, True
        refresh = bool(arguments.get("refresh", False))
        return triage_advisory(query, refresh=refresh), False

    if name == "assist_findings":
        from remmap.llm import LLMConfig, LLMProviderError, parse_llm_modes, run_llm_assist
        path = str(arguments.get("path", "")).strip()
        model_name = str(arguments.get("model", "")).strip()
        if not path or not model_name:
            return {"error": "Missing required arguments: path and model"}, True
        if not Path(path).exists():
            return {"error": f"Path not found: {path}"}, True
        try:
            modes = parse_llm_modes(str(arguments.get("mode", "triage")))
            cfg = LLMConfig(
                provider=str(arguments.get("provider", "ollama") or ""),
                base_url=str(arguments.get("base_url", "") or ""),
                model=model_name,
                api_key_env=str(arguments.get("api_key_env", "") or ""),
                max_findings=int(arguments.get("max_findings", 20) or 20),
            )
            scan_res = scan_auto(path)
            run_llm_assist(scan_res, path, modes=modes, config=cfg)
            return scrub_obj({
                "target": scan_res.target,
                "summary": scan_res.summary(),
                "llm_summary": scan_res.llm_summary,
                "findings": [f.to_dict() for f in scan_res.findings],
                "model_suggestions": scan_res.llm_suggestions,
            }), False
        except (ValueError, LLMProviderError) as exc:
            return {"error": str(exc)}, True

    if name == "scan_repo":
        path = str(arguments.get("path", "")).strip()
        if not path:
            return {"error": "Missing required argument: path"}, True
        min_sev = str(arguments.get("min_severity", "medium"))
        res = scan_repo_tool(path, min_severity=min_sev)
        return res, "error" in res

    if name == "audit_site":
        url = str(arguments.get("url", "")).strip()
        if not url:
            return {"error": "Missing required argument: url"}, True
        res = audit_site_tool(url)
        return res, bool(res.get("blocked"))

    if name == "map_framework":
        query = str(arguments.get("query", "")).strip()
        if not query:
            return {"error": "Missing required argument: query"}, True
        return lookup_framework(query), False

    if name == "optimize_repo":
        path = str(arguments.get("path", ".")).strip() or "."
        res, metrics = scan_optimize_with_metrics(path)
        return scrub_obj({
            "target": res.target,
            "files_scanned": res.files_scanned,
            "summary": res.summary(),
            "metrics": metrics.to_dict(),
            "findings": [f.to_dict() for f in res.findings[:50]],
            "errors": res.errors,
        }), bool(res.errors and not res.findings)

    if name == "doctor_check":
        path = str(arguments.get("path", ".")).strip() or "."
        offline = bool(arguments.get("offline", True))
        include_user = bool(arguments.get("include_user_harnesses", False))
        rep = run_doctor(path, offline=offline, include_user_harnesses=include_user)
        return scrub_obj(rep.to_dict()), False

    if name == "audit_runtime":
        offline = bool(arguments.get("offline", False))
        rep = run_runtime_audit(offline=offline)
        return scrub_obj(rep.to_dict()), False

    if name == "watch_status":
        cfg_p = default_watch_config_path()
        cfg = load_watch_config(cfg_p)
        return scrub_obj({"config_path": str(cfg_p), **cfg.to_dict()}), False

    if name == "explain_rule":
        rid = str(arguments.get("rule_id", "")).strip().upper()
        if not rid:
            return {"error": "Missing required argument: rule_id"}, True
        rule = RULES.get(rid)
        if rule is None:
            close = [k for k in sorted(RULES) if rid in k or k.startswith(rid[:3])][:8]
            return {"error": f"Unknown rule ID: {rid}", "suggestions": close}, True
        return {
            "rule_id": rule.rule_id,
            "title": rule.title,
            "scanner": rule.scanner,
            "severity": rule.severity.value,
            "description": rule.description,
            "remediation": rule.remediation,
            "cwe": list(rule.cwe),
            "owasp_agentic": list(rule.owasp_agentic),
            "owasp_mcp": list(rule.owasp_mcp),
            "mitre_atlas": list(rule.mitre_atlas),
            "tags": rule.tags,
            "help_uri": rule.help_uri,
            "inline_ignore": f"# remmap-ignore: {rule.rule_id} -- <reason>",
        }, False

    if name == "scan_diff":
        path = str(arguments.get("path", ".")).strip() or "."
        base_ref = arguments.get("base_ref")
        staged = bool(arguments.get("staged", False))
        min_sev = str(arguments.get("min_severity", "medium")).lower()
        try:
            git_root, changed = get_changed_files(
                path,
                base_ref=str(base_ref) if base_ref else None,
                staged=staged,
            )
        except ValueError as exc:
            return {"error": str(exc)}, True
        if not changed:
            return scrub_obj({
                "target": path,
                "git_root": str(git_root),
                "changed_files": [],
                "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0},
                "findings": [],
            }), False
        res = scan_auto(path)
        filter_result_to_changed_files(res, path, git_root, changed)
        sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(min_sev, 2)
        res.findings = [f for f in res.findings if f.severity.rank >= sev_rank]
        return scrub_obj({
            "target": res.target,
            "git_root": str(git_root),
            "changed_files": sorted(changed),
            "summary": res.summary(),
            "findings": [f.to_dict() for f in res.findings[:100]],
            "errors": res.errors,
        }), False

    if name == "scan_snippet":
        content = arguments.get("content")
        filename = str(arguments.get("filename", "")).strip()
        if not isinstance(content, str) or not filename:
            return {"error": "Missing required arguments: content and filename"}, True
        subcmd = str(arguments.get("subcommand", "scan")).strip() or "scan"
        min_sev = str(arguments.get("min_severity", "low")).lower()
        try:
            res = scan_snippet(content, filename, subcommand=subcmd)
        except ValueError as exc:
            return {"error": str(exc)}, True
        sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(min_sev, 1)
        res.findings = [f for f in res.findings if f.severity.rank >= sev_rank]
        return scrub_obj({
            "filename": res.target,
            "subcommand": subcmd,
            "summary": res.summary(),
            "findings": [f.to_dict() for f in res.findings[:100]],
            "errors": res.errors,
        }), False


    if name == "list_modules":
        from remmap.modules import list_modules_summary
        return {"modules": list_modules_summary()}, False

    if name == "compliance_report":
        from remmap.compliance import build_compliance_report
        target = str(arguments.get("path", "")).strip()
        if not target:
            return {"error": "Missing required argument 'path'."}, True
        fw = str(arguments.get("framework", "all"))
        res = scan_auto(target)
        return build_compliance_report(res, framework=fw), False

    if name == "redteam_scan":
        from remmap.redteam import redteam_resilience_score, scan_redteam
        target = str(arguments.get("path", "")).strip()
        if not target:
            return {"error": "Missing required argument 'path'."}, True
        res = scan_redteam(target)
        return {
            "target": target,
            "resilience_score": redteam_resilience_score(res),
            "findings_count": len(res.findings),
            "findings": [f.to_dict() for f in res.findings],
        }, False

    if name == "audit_ai_security":
        mode = str(arguments.get("mode", "")).strip().lower()
        target = str(arguments.get("target", "")).strip()
        live = bool(arguments.get("live", False))
        if mode == "mcp_auth":
            from remmap.scanners.mcp_auth import scan_mcp_auth, scan_mcp_auth_live
            res = scan_mcp_auth_live(target) if live else scan_mcp_auth(target)
        elif mode == "xmcp":
            from remmap.scanners.xmcp import scan_xmcp, scan_xmcp_live
            res = scan_xmcp_live(target) if live else scan_xmcp(target)
        elif mode == "mcp_conformance":
            from remmap.scanners.mcp_conformance import scan_mcp_conformance, scan_mcp_conformance_live
            res = scan_mcp_conformance_live(target) if live else scan_mcp_conformance(target)
        elif mode == "mcp_monitor":
            from remmap.scanners.mcp_monitor import scan_mcp_monitor, scan_mcp_monitor_live
            res = scan_mcp_monitor_live(target) if live else scan_mcp_monitor(target)
        elif mode == "a2a":
            from remmap.scanners.a2a import scan_a2a, scan_a2a_live
            res = scan_a2a_live(target) if live else scan_a2a(target)
        elif mode == "skill":
            from remmap.scanners.skill import scan_skill
            res = scan_skill(target)
        elif mode == "mcp":
            from remmap.scanners.mcp import scan_mcp
            res = scan_mcp(target)
        elif mode == "model":
            from remmap.scanners.model import scan_model
            res = scan_model(target)
        elif mode == "trace":
            from remmap.scanners.trace import scan_trace
            res = scan_trace(target)
        else:
            return {"error": f"Unsupported audit_ai_security mode: {mode!r}"}, True
        return {
            "mode": mode,
            "live": live,
            "target": target,
            "files_scanned": res.files_scanned,
            "errors": res.errors,
            "total_findings": len(res.findings),
            "findings": [f.to_dict() for f in res.findings],
        }, bool(res.errors and not res.files_scanned)

    if name == "guard_check":
        from remmap.scanners.guardrails import sanitize_guard_text
        text = str(arguments.get("text", ""))
        context = str(arguments.get("context", "prompt"))
        return sanitize_guard_text(text, context=context), False

    if name == "audit_network":
        mode = str(arguments.get("mode", "")).strip().lower()
        target = str(arguments.get("target", "")).strip()
        live = bool(arguments.get("live", False))
        if not target:
            return {"error": "Missing required 'target'"}, True
        if mode == "netconfig":
            from remmap.scanners.network import scan_network
            res = scan_network(target)
        elif mode == "bgp":
            from remmap.scanners.bgp import scan_bgp
            res = scan_bgp(target)
        elif mode == "firewall":
            from remmap.scanners.firewall import scan_firewall
            res = scan_firewall(target)
        elif mode == "dmarc":
            from remmap.scanners.dmarc import scan_dmarc
            res = scan_dmarc(target)
        elif mode == "dns":
            from remmap.scanners.dns import scan_dns, scan_dns_live
            res = scan_dns_live(target) if live else scan_dns(target)
        elif mode == "dnssec":
            from remmap.scanners.dnssec import DEFAULT_DOH_RESOLVER, scan_dnssec, scan_dnssec_live
            res = scan_dnssec_live(target, resolver=str(arguments.get("resolver") or DEFAULT_DOH_RESOLVER)) if live else scan_dnssec(target)
        elif mode == "tls":
            from remmap.scanners.tls import scan_tls, scan_tls_live
            res = scan_tls_live(target) if live else scan_tls(target)
        elif mode == "rpki":
            from remmap.scanners.rpki import scan_rpki, scan_rpki_live
            res = scan_rpki_live(target, str(arguments.get("asn") or "")) if live else scan_rpki(target)
        else:
            return {"error": f"Unsupported audit_network mode: {mode!r}"}, True
        return {
            "mode": mode,
            "live": live,
            "target": target,
            "files_scanned": res.files_scanned,
            "errors": res.errors,
            "total_findings": len(res.findings),
            "findings": [f.to_dict() for f in res.findings],
        }, bool(res.errors and not res.files_scanned)

    if name == "threat_feed":
        from remmap.threats import DEFAULT_BASE, feed_url, fetch_feed, fetch_stix, filter_advisories, summarize
        action = str(arguments.get("action", "url")).strip().lower()
        base = str(arguments.get("base") or DEFAULT_BASE)
        fmt = str(arguments.get("format") or "json")
        sev = arguments.get("severity")
        min_sev = arguments.get("min_severity")
        pkg = arguments.get("package")
        kev = bool(arguments.get("kev", False))
        window = arguments.get("window")
        try:
            if action == "url":
                return {"action": "url", "url": feed_url(fmt, base=base, severity=sev, window=window, kev=kev)}, False
            if action == "stix":
                return fetch_stix(base=base, window=window), False
            if action in ("list", "check"):
                feed = fetch_feed(base=base, window=window)
                items = filter_advisories(
                    feed.get("advisories"),
                    min_severity=min_sev or ("critical" if action == "check" else None),
                    package=pkg,
                    kev=kev,
                    severity=sev,
                )
                return {
                    "action": action,
                    "failed": bool(action == "check" and items),
                    "summary": summarize(items),
                    "advisories": items[:100],
                }, False
            return {"error": f"Unsupported threat_feed action: {action!r}"}, True
        except Exception as exc:
            return {"error": str(exc)}, True

    if name == "siem_config":
        from remmap.siem import render_siem_config
        platform = str(arguments.get("platform") or "list").strip().lower()
        log_path = arguments.get("log_path")
        event_format = arguments.get("event_format")
        try:
            return render_siem_config(
                platform,
                log_path=str(log_path) if log_path else None,
                event_format=str(event_format) if event_format else None,
            ), False
        except ValueError as exc:
            return {"error": str(exc)}, True

    if name == "audit_site_agent_readiness":
        from remmap.scanners.llms import scan_llms, scan_llms_url
        from remmap.scanners.schema_audit import scan_schema, scan_schema_url
        target = str(arguments.get("target") or "")
        kind = str(arguments.get("kind") or "both").lower()
        live = bool(arguments.get("live", False))
        out = {}
        if kind in ("llms", "both"):
            r = scan_llms_url(target) if live else scan_llms(target)
            out["llms"] = r.to_dict()
        if kind in ("schema", "both"):
            r = scan_schema_url(target) if live else scan_schema(target)
            out["schema"] = r.to_dict()
        return out, False

    if name == "audit_crawl_log":
        from remmap.scanners.crawl_log import scan_crawl_log
        r = scan_crawl_log(
            str(arguments.get("path") or ""),
            robots_path=arguments.get("robots_path"),
            llms_path=arguments.get("llms_path"),
        )
        return r.to_dict(), False

    if name == "audit_telemetry":
        from remmap.scanners.telemetry import scan_telemetry
        r = scan_telemetry(str(arguments.get("path") or ""))
        return r.to_dict(), False

    if name == "triage_snapshot":
        from remmap.scanners.triage import list_triage_checklists, render_triage_checklist, scan_triage
        ck = arguments.get("checklist")
        if ck:
            ck_s = str(ck).strip().lower()
            if ck_s == "list":
                return {"checklists": list_triage_checklists()}, False
            return {"checklist": ck_s, "content": render_triage_checklist(ck_s, fmt="text")}, False
        r = scan_triage(str(arguments.get("path") or ""), ioc_paths=arguments.get("ioc_paths") or [])
        return r.to_dict(), False

    if name == "cra_and_packs":
        from remmap.cra_clock import build_cra_draft, compute_cra_clock, triage_cra
        from remmap.crosswalk import audit_regulatory_citations, load_drift_report, lookup_crosswalk
        from remmap.packs import list_packs, render_profile_toml, show_pack
        action = str(arguments.get("action") or "packs_list").strip().lower()
        try:
            if action == "cra_triage":
                return triage_cra(str(arguments.get("kind") or "vuln"), actively_exploited=arguments.get("actively_exploited"), cve=arguments.get("cve")), False
            if action == "cra_clock":
                return compute_cra_clock(str(arguments.get("kind") or "vuln"), str(arguments.get("aware_at") or "")), False
            if action == "cra_draft":
                return build_cra_draft(str(arguments.get("kind") or "vuln"), aware_at=arguments.get("aware_at"), cve=arguments.get("cve")), False
            if action == "crosswalk_citations":
                return audit_regulatory_citations(framework=arguments.get("query")), False
            if action == "crosswalk_drift":
                return load_drift_report(), False
            if action == "crosswalk_lookup":
                return lookup_crosswalk(str(arguments.get("query") or "ASI01")), False
            if action == "packs_list":
                return list_packs(), False
            if action == "packs_show":
                return show_pack(str(arguments.get("query") or "semgrep")), False
            if action == "packs_profile":
                q = str(arguments.get("query") or "agent-strict")
                return {"profile": q, "toml": render_profile_toml(q)}, False
            return {"error": f"Unknown cra_and_packs action: {action!r}"}, True
        except Exception as exc:
            return {"error": str(exc)}, True

    if name == "audit_deps":
        from remmap.scanners.deps import scan_deps
        target = str(arguments.get("path") or ".").strip() or "."
        live = bool(arguments.get("live", False))
        min_sev_s = str(arguments.get("min_severity") or "low").strip().lower()
        res = scan_deps(target, live=live)
        try:
            min_sev = Severity.from_str(min_sev_s)
            filtered = [f for f in res.findings if f.severity.rank >= min_sev.rank]
        except Exception:
            filtered = list(res.findings)
        return scrub_obj({
            "target": res.target,
            "live": live,
            "files_scanned": res.files_scanned,
            "summary": res.summary(),
            "errors": res.errors,
            "findings": [f.to_dict() for f in filtered[:100]],
        }), bool(res.errors and not res.files_scanned)

    if name == "scan_agents":
        from remmap.scanners.agents import scan_agents
        target = str(arguments.get("path") or ".").strip() or "."
        include_user = bool(arguments.get("include_user", True))
        list_only = bool(arguments.get("list_only", False))
        min_sev_s = str(arguments.get("min_severity") or "medium").strip().lower()
        res = scan_agents(target, include_user=include_user, include_repo=True, list_only=list_only)
        try:
            min_sev = Severity.from_str(min_sev_s)
            filtered = [f for f in res.findings if f.severity.rank >= min_sev.rank]
        except Exception:
            filtered = list(res.findings)
        return scrub_obj({
            "target": res.target,
            "inventory": res.inventory,
            "scanners_run": res.scanners_run,
            "files_scanned": res.files_scanned,
            "summary": res.summary(),
            "errors": res.errors,
            "findings": [f.to_dict() for f in filtered[:100]],
        }), False

    return {"error": f"Unknown tool: {name}"}, True


def handle_jsonrpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 request/notification dict and return response dict (or None for notifications)."""
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    # Notifications have no 'id' and must not receive a response
    if method == "notifications/initialized" or (msg_id is None and isinstance(method, str) and method.startswith("notifications/")):
        return None

    if method == "initialize":
        client_proto = params.get("protocolVersion") if isinstance(params, dict) else None
        proto = client_proto if isinstance(client_proto, str) and client_proto else PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": "remmap",
                    "version": __version__,
                },
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params: 'name' is required."},
            }
        tool_name = params["name"]
        tool_args = params.get("arguments") or {}
        if not isinstance(tool_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params: 'arguments' must be an object."},
            }
        try:
            payload, is_err = _dispatch_tool(tool_name, tool_args)
        except Exception as exc:
            payload, is_err = {"error": str(exc)}, True
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "structuredContent": payload,
                "isError": is_err,
            },
        }

    if msg_id is None:
        return None

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_stdio_server(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Run the RemMap MCP server over newline-delimited JSON-RPC 2.0 stdio."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout

    try:
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                out_stream.write(json.dumps(err_resp) + "\n")
                out_stream.flush()
                continue

            if not isinstance(msg, dict):
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: expected JSON object."},
                }
                out_stream.write(json.dumps(err_resp) + "\n")
                out_stream.flush()
                continue

            resp = handle_jsonrpc_message(msg)
            if resp is not None:
                out_stream.write(json.dumps(resp) + "\n")
                out_stream.flush()

        return 0
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            os.close(devnull)
        except OSError:
            pass
        return 0
