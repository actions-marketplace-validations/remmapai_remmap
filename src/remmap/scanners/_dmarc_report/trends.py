"""Multi-day DMARC trend analysis and new-sender anomaly detection with optional history state."""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .analyzer import classify_record
from .model import AggregateReport, Finding

HISTORY_SCHEMA = "remmap-dmarc-report-history/1"


@dataclass(frozen=True)
class DayStats:
    date: str
    total: int
    passed: int
    spoofing: int
    source_ips: tuple[str, ...]
    domains: tuple[str, ...]

    @property
    def pass_rate(self) -> float:
        return (self.passed / self.total * 100.0) if self.total else 100.0

    @property
    def spoofing_rate(self) -> float:
        return (self.spoofing / self.total * 100.0) if self.total else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "date": self.date,
            "total_messages": self.total,
            "passed_messages": self.passed,
            "spoofing_messages": self.spoofing,
            "pass_rate": round(self.pass_rate, 2),
            "spoofing_rate": round(self.spoofing_rate, 2),
            "source_ips": list(self.source_ips),
            "domains": list(self.domains),
        }


def _day_of(ts: int) -> str:
    if ts <= 0:
        return "unknown"
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return "unknown"


def build_daily_series(reports: Iterable[AggregateReport]) -> list[DayStats]:
    buckets: dict[str, dict[str, Any]] = {}
    for rep in reports:
        day = _day_of(rep.metadata.begin_timestamp)
        b = buckets.setdefault(day, {"total": 0, "passed": 0, "spoofing": 0, "ips": set(), "domains": set()})
        if rep.policy_published.domain:
            b["domains"].add(rep.policy_published.domain)
        for rec in rep.records:
            b["total"] += rec.count
            if rec.dmarc_pass:
                b["passed"] += rec.count
            if classify_record(rec) == "unknown_spoofing":
                b["spoofing"] += rec.count
            if rec.source_ip:
                b["ips"].add(rec.source_ip)
            for d in (rec.header_from, rec.envelope_from):
                if d:
                    b["domains"].add(d)
            for s in rec.spf_results:
                if s.domain:
                    b["domains"].add(s.domain)
            for d in rec.dkim_results:
                if d.domain:
                    b["domains"].add(d.domain)
    series = [
        DayStats(
            date=day,
            total=b["total"],
            passed=b["passed"],
            spoofing=b["spoofing"],
            source_ips=tuple(sorted(b["ips"])),
            domains=tuple(sorted(b["domains"])),
        )
        for day, b in buckets.items()
    ]
    series.sort(key=lambda d: (d.date == "unknown", d.date))
    return series


def load_history(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"schema": HISTORY_SCHEMA, "days": [], "seen_ips": [], "seen_domains": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid history file: {path}")
    data.setdefault("days", [])
    data.setdefault("seen_ips", [])
    data.setdefault("seen_domains", [])
    return data


def merge_history(history: dict[str, Any], series: list[DayStats]) -> dict[str, Any]:
    days = {d.get("date"): d for d in history.get("days", []) if isinstance(d, dict) and d.get("date")}
    seen_ips = set(history.get("seen_ips", []))
    seen_domains = set(history.get("seen_domains", []))
    for day in series:
        prev = days.get(day.date)
        if prev:
            ips = set(prev.get("source_ips", [])) | set(day.source_ips)
            doms = set(prev.get("domains", [])) | set(day.domains)
            days[day.date] = {
                "date": day.date,
                "total_messages": int(prev.get("total_messages", 0)) + day.total,
                "passed_messages": int(prev.get("passed_messages", 0)) + day.passed,
                "spoofing_messages": int(prev.get("spoofing_messages", 0)) + day.spoofing,
                "source_ips": sorted(ips),
                "domains": sorted(doms),
            }
        else:
            days[day.date] = day.to_dict()
        seen_ips.update(day.source_ips)
        seen_domains.update(day.domains)
    ordered = sorted(days.values(), key=lambda d: (d.get("date") == "unknown", str(d.get("date"))))
    return {
        "schema": HISTORY_SCHEMA,
        "days": ordered,
        "seen_ips": sorted(seen_ips),
        "seen_domains": sorted(seen_domains),
    }


def write_history(path: Path, history: dict[str, Any], series: list[DayStats]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(merge_history(history, series), indent=2) + "\n", encoding="utf-8")


def _hist_rate(d: dict[str, Any]) -> tuple[float, float, int]:
    total = int(d.get("total_messages", 0) or 0)
    passed = int(d.get("passed_messages", 0) or 0)
    spoof = int(d.get("spoofing_messages", 0) or 0)
    if total <= 0:
        return 100.0, 0.0, 0
    return passed / total * 100.0, spoof / total * 100.0, total


def analyze_trends(
    series: list[DayStats],
    mk,
    *,
    history: dict[str, Any] | None = None,
    pass_rate_drop: float = 10.0,
    spoofing_spike_points: float = 10.0,
    domain: str = "",
) -> list[Finding]:
    """Detect day-over-day pass-rate drops, spoofing spikes, and previously unseen senders."""
    findings: list[Finding] = []
    hist_days: list[dict[str, Any]] = []
    seen_ips: set[str] = set()
    seen_domains: set[str] = set()
    have_history = history is not None
    if history:
        current_dates = {d.date for d in series}
        hist_days = [
            d for d in history.get("days", [])
            if isinstance(d, dict) and d.get("date") and d.get("date") not in current_dates
        ]
        hist_days.sort(key=lambda d: str(d.get("date")))
        seen_ips = set(history.get("seen_ips", []))
        seen_domains = set(history.get("seen_domains", []))
        # Senders observed only on the same dates being re-analyzed are not "previous".
        for d in history.get("days", []):
            if isinstance(d, dict) and d.get("date") in current_dates:
                pass

    # Build comparison chain: history days followed by current days.
    chain: list[tuple[str, float, float, int, bool]] = []
    for d in hist_days:
        pr, sr, total = _hist_rate(d)
        chain.append((str(d.get("date")), pr, sr, total, False))
    for d in series:
        chain.append((d.date, d.pass_rate, d.spoofing_rate, d.total, True))

    for i in range(1, len(chain)):
        date, pr, sr, total, is_current = chain[i]
        if not is_current or total == 0:
            continue
        prev_date, prev_pr, prev_sr, prev_total, _ = chain[i - 1]
        if prev_total == 0:
            continue
        drop = prev_pr - pr
        if drop >= pass_rate_drop:
            findings.append(mk(
                "DMARC028",
                f"DMARC pass rate dropped {drop:.2f} points from {prev_pr:.2f}% on {prev_date} to {pr:.2f}% on {date}.",
                f"trend:{date}",
                domain=domain,
                severity="error" if drop >= 25.0 else "warning",
            ))
        spike = sr - prev_sr
        if spike >= spoofing_spike_points and sr > 0:
            findings.append(mk(
                "DMARC028",
                f"Unknown/spoofing volume spiked from {prev_sr:.2f}% of messages on {prev_date} to {sr:.2f}% on {date}.",
                f"trend:{date}",
                domain=domain,
                severity="error",
            ))

    # New senders: compare against history, and within a multi-day batch against earlier days.
    if have_history and (seen_ips or seen_domains or hist_days):
        cur_ips = {ip for d in series for ip in d.source_ips}
        cur_domains = {dom for d in series for dom in d.domains}
        new_ips = sorted(cur_ips - seen_ips)
        new_domains = sorted(cur_domains - seen_domains)
        if new_ips:
            findings.append(mk(
                "DMARC029",
                f"Previously unseen sending IP(s) compared with history: {', '.join(new_ips[:25])}{' ...' if len(new_ips) > 25 else ''}.",
                "history:new-senders",
                domain=domain,
                source_ip=new_ips[0],
                count=len(new_ips),
            ))
        if new_domains:
            findings.append(mk(
                "DMARC029",
                f"Previously unseen sending/authenticated domain(s) compared with history: {', '.join(new_domains[:25])}{' ...' if len(new_domains) > 25 else ''}.",
                "history:new-domains",
                domain=domain,
                count=len(new_domains),
            ))

    dated = [d for d in series if d.date != "unknown"]
    if len(dated) >= 2:
        prior_ips: set[str] = set(dated[0].source_ips)
        prior_domains: set[str] = set(dated[0].domains)
        for d in dated[1:]:
            new_ips = sorted(set(d.source_ips) - prior_ips - (seen_ips if have_history else set()))
            new_domains = sorted(set(d.domains) - prior_domains - (seen_domains if have_history else set()))
            if new_ips:
                findings.append(mk(
                    "DMARC029",
                    f"New sending IP(s) first seen on {d.date}: {', '.join(new_ips[:25])}{' ...' if len(new_ips) > 25 else ''}.",
                    f"trend:{d.date}",
                    domain=domain,
                    source_ip=new_ips[0],
                    count=len(new_ips),
                ))
            if new_domains:
                findings.append(mk(
                    "DMARC029",
                    f"New domain(s) first seen on {d.date}: {', '.join(new_domains[:25])}{' ...' if len(new_domains) > 25 else ''}.",
                    f"trend:{d.date}",
                    domain=domain,
                    count=len(new_domains),
                ))
            prior_ips.update(d.source_ips)
            prior_domains.update(d.domains)
    return findings
