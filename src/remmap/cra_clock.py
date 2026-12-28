"""EU Cyber Resilience Act (CRA) Article 14 Triage, 24h/72h/14d Deadline Clock & Draft Generator."""

from __future__ import annotations

from typing import Any

from remmap.scanners._cra_clock import clock as _cra_clock
from remmap.scanners._cra_clock import draft as _cra_draft
from remmap.scanners._cra_clock import render as _cra_render
from remmap.scanners._cra_clock import triage as _cra_triage


def _norm_kind(kind: str) -> str:
    k = (kind or "vulnerability").strip().lower()
    return "vulnerability" if k in ("vuln", "vulnerability") else k


def triage_cra(
    kind: str,
    *,
    actively_exploited: bool | None = None,
    reliable_evidence: bool | None = None,
    severe_impact: bool | None = None,
    affects_protection: bool | None = None,
    malicious_code: bool | None = None,
    cve: str | None = None,
    check_live_feeds: bool = False,
) -> dict[str, Any]:
    return _cra_triage.triage(
        _norm_kind(kind),
        actively_exploited=actively_exploited,
        reliable_evidence=reliable_evidence,
        severe_impact=severe_impact,
        affects_protection=affects_protection,
        malicious_code=malicious_code,
        cve=cve,
        check_feeds_live=check_live_feeds,
    )


def compute_cra_clock(
    kind: str,
    aware_at: str,
    *,
    fix_available_at: str | None = None,
    resolved_at: str | None = None,
    notified_72h_at: str | None = None,
    now: str | None = None,
    warn_within_hours: float | None = None,
) -> dict[str, Any]:
    return _cra_clock.compute_clock(
        _norm_kind(kind),
        aware_at,
        fix_available_at=fix_available_at,
        resolved_at=resolved_at,
        notified_72h_at=notified_72h_at,
        now=now,
        warn_within_hours=warn_within_hours,
    )


def build_cra_draft(
    kind: str,
    *,
    stage: str = "all",
    product: str | None = None,
    product_version: str | None = None,
    aware_at: str | None = None,
    summary: str | None = None,
    cve: list[str] | str | None = None,
    severity: str | None = None,
) -> dict[str, Any]:
    return _cra_draft.build_draft(
        _norm_kind(kind),
        stage=stage,
        product=product,
        product_version=product_version,
        aware_at=aware_at,
        summary=summary,
        cve=cve,
        severity=severity,
    )


def render_cra_markdown(payload: dict[str, Any], mode: str = "clock") -> str:
    if mode == "triage":
        return _cra_render.render_triage_markdown(payload)
    if mode == "draft":
        return _cra_render.render_draft_markdown(payload)
    return _cra_render.render_clock_markdown(payload)
