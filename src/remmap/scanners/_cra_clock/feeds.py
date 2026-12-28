"""Optional live cross-check of a CVE against public exploited-vulnerability feeds.

Only used when --check-feeds is requested. Matching is by exact identifier
(CVE ID or alias). A feed listing is supporting evidence only; it does not by
itself establish that a vulnerability is contained in a given product.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable

from .net import fetch_text

REMMAP_THREATS_URL = "https://remmap.com/threats.json"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def normalize_cve(value: str) -> str:
    v = value.strip().upper()
    if not CVE_RE.match(v):
        raise ValueError(f"Invalid CVE identifier: {value!r} (expected CVE-YYYY-NNNN)")
    return v


def _ids(entry: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for key in ("id", "cveID", "cve"):
        if isinstance(entry.get(key), str):
            out.add(entry[key].upper())
    for alias in entry.get("aliases") or []:
        if isinstance(alias, str):
            out.add(alias.upper())
    return out


def check_remmap_threats(cve: str, fetch: Callable[[str], str] = fetch_text) -> dict[str, Any]:
    data = json.loads(fetch(REMMAP_THREATS_URL))
    advisories = data.get("advisories") if isinstance(data, dict) else None
    if not isinstance(advisories, list):
        raise RuntimeError("Unexpected remmap threats feed format")
    for adv in advisories:
        if isinstance(adv, dict) and cve in _ids(adv):
            sources = [s for s in (adv.get("sources") or []) if isinstance(s, str)]
            return {
                "feed": "remmap.com/threats.json",
                "url": REMMAP_THREATS_URL,
                "status": "listed",
                "known_exploited": bool(adv.get("known_exploited")) or "CISA KEV" in sources,
                "matched_id": adv.get("id"),
                "sources": sources,
                "feed_generated_at": data.get("generated_at_utc"),
            }
    return {
        "feed": "remmap.com/threats.json",
        "url": REMMAP_THREATS_URL,
        "status": "not_listed",
        "known_exploited": False,
        "feed_generated_at": data.get("generated_at_utc"),
        "note": "The feed is a rolling snapshot; absence is not evidence that a CVE is unexploited.",
    }


def check_cisa_kev(cve: str, fetch: Callable[[str], str] = fetch_text) -> dict[str, Any]:
    data = json.loads(fetch(CISA_KEV_URL))
    vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(vulns, list):
        raise RuntimeError("Unexpected CISA KEV feed format")
    for v in vulns:
        if isinstance(v, dict) and cve in _ids(v):
            return {
                "feed": "CISA Known Exploited Vulnerabilities catalog",
                "url": CISA_KEV_URL,
                "status": "listed",
                "known_exploited": True,
                "date_added": v.get("dateAdded"),
                "catalog_version": data.get("catalogVersion"),
            }
    return {
        "feed": "CISA Known Exploited Vulnerabilities catalog",
        "url": CISA_KEV_URL,
        "status": "not_listed",
        "known_exploited": False,
        "catalog_version": data.get("catalogVersion"),
    }


def check_feeds(cve: str, fetch: Callable[[str], str] = fetch_text) -> list[dict[str, Any]]:
    results = []
    for fn in (check_remmap_threats, check_cisa_kev):
        try:
            results.append(fn(cve, fetch))
        except Exception as exc:  # network or format failure: report, never crash triage
            results.append({"feed": fn.__name__.replace("check_", ""), "status": "unavailable", "error": str(exc)})
    return results
