"""Deterministic CRA Article 14 deadline calculator."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from . import DISCLAIMER, SOURCE_NOTE, __version__
from .timeutil import add_months, fmt_utc, hours_between, parse_iso, utc_now

KINDS = ("vulnerability", "incident")


def _status(due: datetime | None, now: datetime, warn_hours: float | None) -> tuple[str, float | None]:
    if due is None:
        return "pending_trigger", None
    remaining = hours_between(now, due)
    if now > due:
        return "overdue", round(remaining, 2)
    if warn_hours is not None and remaining <= warn_hours:
        return "imminent", round(remaining, 2)
    return "upcoming", round(remaining, 2)


def compute_clock(
    kind: str,
    aware_at: str,
    *,
    fix_available_at: str | None = None,
    resolved_at: str | None = None,
    notified_72h_at: str | None = None,
    now: str | None = None,
    warn_within_hours: float | None = None,
) -> dict[str, Any]:
    kind = (kind or "").strip().lower()
    if kind not in KINDS:
        raise ValueError("kind must be 'vulnerability' or 'incident'")
    if warn_within_hours is not None and warn_within_hours < 0:
        raise ValueError("warn-within-hours must be >= 0")

    aware, aware_assumed = parse_iso(aware_at, "aware-at")
    now_dt, now_assumed = (parse_iso(now, "now") if now else (utc_now(), False))
    notes: list[str] = []
    if aware_assumed:
        notes.append("aware-at had no UTC offset; interpreted as UTC.")

    early_ref = "Art. 14(2)(a)" if kind == "vulnerability" else "Art. 14(4)(a)"
    notif_ref = "Art. 14(2)(b)" if kind == "vulnerability" else "Art. 14(4)(b)"
    final_ref = "Art. 14(2)(c)" if kind == "vulnerability" else "Art. 14(4)(c)"

    early_due = aware + timedelta(hours=24)
    notif_due = aware + timedelta(hours=72)

    deadlines: list[dict[str, Any]] = []
    for stage, ref, due, rule in (
        ("early_warning", early_ref, early_due, "24 hours after becoming aware"),
        ("notification", notif_ref, notif_due, "72 hours after becoming aware"),
    ):
        st, rem = _status(due, now_dt, warn_within_hours)
        deadlines.append({"stage": stage, "basis": ref, "rule": rule, "due_at_utc": fmt_utc(due), "status": st, "hours_remaining": rem})

    final: dict[str, Any] = {"stage": "final_report", "basis": final_ref}
    if kind == "vulnerability":
        trigger = fix_available_at or resolved_at
        final["rule"] = "14 days after a corrective or mitigating measure is available"
        if trigger:
            trig, trig_assumed = parse_iso(trigger, "fix-available-at")
            if trig_assumed:
                notes.append("fix-available-at had no UTC offset; interpreted as UTC.")
            if trig < aware:
                notes.append("fix-available-at is earlier than aware-at; check the inputs.")
            due = trig + timedelta(days=14)
            final["trigger_at_utc"] = fmt_utc(trig)
            final["due_at_utc"] = fmt_utc(due)
        else:
            due = None
            final["due_at_utc"] = None
            final["note"] = "Provide --fix-available-at once a corrective or mitigating measure is available."
    else:
        final["rule"] = "one calendar month after submission of the 72-hour incident notification"
        if notified_72h_at:
            sub, sub_assumed = parse_iso(notified_72h_at, "notified-72h-at")
            if sub_assumed:
                notes.append("notified-72h-at had no UTC offset; interpreted as UTC.")
            if sub < aware:
                notes.append("notified-72h-at is earlier than aware-at; check the inputs.")
            final["trigger_at_utc"] = fmt_utc(sub)
            final["trigger"] = "notification_submitted_at"
        else:
            sub = notif_due
            final["trigger_at_utc"] = fmt_utc(sub)
            final["trigger"] = "estimated_from_72h_deadline"
            final["note"] = (
                "No --notified-72h-at given; estimated from the 72-hour deadline. If the incident "
                "notification was submitted earlier, the final report is due earlier."
            )
        due = add_months(sub, 1)
        final["due_at_utc"] = fmt_utc(due)
    st, rem = _status(due, now_dt, warn_within_hours)
    final["status"] = st
    final["hours_remaining"] = rem
    deadlines.append(final)

    statuses = [d["status"] for d in deadlines]
    if "overdue" in statuses:
        overall = "overdue"
    elif "imminent" in statuses:
        overall = "imminent"
    elif "pending_trigger" in statuses:
        overall = "on_track_final_pending"
    else:
        overall = "on_track"

    if aware < datetime(2026, 9, 11, tzinfo=aware.tzinfo):
        notes.append("aware-at is before 11 September 2026, when Article 14 started to apply (Art. 71(2)).")

    return {
        "tool": "remmap-cra-clock",
        "version": __version__,
        "command": "clock",
        "kind": kind,
        "aware_at_utc": fmt_utc(aware),
        "now_utc": fmt_utc(now_dt),
        "warn_within_hours": warn_within_hours,
        "deadlines": deadlines,
        "overall_status": overall,
        "notes": notes,
        "source_note": SOURCE_NOTE,
        "disclaimer": DISCLAIMER,
    }
