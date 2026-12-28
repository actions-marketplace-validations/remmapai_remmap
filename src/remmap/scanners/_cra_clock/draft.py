"""Structured, paste-ready CRA Article 14 notification drafts."""

from __future__ import annotations

from typing import Any

from . import DISCLAIMER, SOURCE_NOTE, __version__
from .clock import compute_clock
from .feeds import normalize_cve
from .timeutil import fmt_utc, parse_iso

KINDS = ("vulnerability", "incident")
STAGES = ("early-warning", "notification", "final", "all")

PLATFORM_NOTE = (
    "Submit via ENISA's Single Reporting Platform (Art. 16), which is web-form based and "
    "has no public API. This draft is for a human to review and paste into that platform; "
    "remmap-cra-clock never submits anything."
)

PLACEHOLDER = "[to be completed]"


def _stage_fields(kind: str, stage: str) -> tuple[str, str, list[tuple[str, str]]]:
    if kind == "vulnerability":
        table = {
            "early-warning": ("Early warning notification", "Art. 14(2)(a)", [
                ("member_states", "Member States where the product has been made available (where applicable)"),
            ]),
            "notification": ("Vulnerability notification", "Art. 14(2)(b)", [
                ("product", "General information about the product with digital elements"),
                ("nature", "General nature of the exploit and of the vulnerability"),
                ("measures_taken", "Corrective or mitigating measures taken"),
                ("user_measures", "Corrective or mitigating measures that users can take"),
                ("sensitivity", "How sensitive the notified information is considered to be (where applicable)"),
            ]),
            "final": ("Final report", "Art. 14(2)(c)", [
                ("description", "Description of the vulnerability, including its severity and impact"),
                ("threat_actor", "Information concerning any malicious actor that exploited the vulnerability (where available)"),
                ("fix_details", "Details about the security update or other corrective measures made available"),
            ]),
        }
    else:
        table = {
            "early-warning": ("Early warning notification", "Art. 14(4)(a)", [
                ("malicious_suspected", "Whether the incident is suspected of being caused by unlawful or malicious acts"),
                ("member_states", "Member States where the product has been made available (where applicable)"),
            ]),
            "notification": ("Incident notification", "Art. 14(4)(b)", [
                ("nature", "General information about the nature of the incident"),
                ("initial_assessment", "Initial assessment of the incident"),
                ("measures_taken", "Corrective or mitigating measures taken"),
                ("user_measures", "Corrective or mitigating measures that users can take"),
                ("sensitivity", "How sensitive the notified information is considered to be (where applicable)"),
            ]),
            "final": ("Final report", "Art. 14(4)(c)", [
                ("description", "Detailed description of the incident, including its severity and impact"),
                ("root_cause", "Type of threat or root cause likely to have triggered the incident"),
                ("mitigation", "Applied and ongoing mitigation measures"),
            ]),
        }
    return table[stage]


def build_draft(
    kind: str,
    *,
    stage: str = "all",
    product: str | None = None,
    product_version: str | None = None,
    aware_at: str | None = None,
    summary: str | None = None,
    member_states: str | None = None,
    mitigation_status: str | None = None,
    user_measures: str | None = None,
    cve: list[str] | str | None = None,
    advisory: list[str] | str | None = None,
    severity: str | None = None,
    threat_actor: str | None = None,
    root_cause: str | None = None,
    malicious_suspected: str | None = None,
    sensitivity: str | None = None,
    fix_available_at: str | None = None,
    notified_72h_at: str | None = None,
) -> dict[str, Any]:
    kind = (kind or "").strip().lower()
    if kind not in KINDS:
        raise ValueError("kind must be 'vulnerability' or 'incident'")
    stage = (stage or "all").strip().lower()
    if stage not in STAGES:
        raise ValueError("stage must be one of: " + ", ".join(STAGES))

    def as_list(v: list[str] | str | None) -> list[str]:
        if v is None:
            return []
        if isinstance(v, str):
            return [x.strip() for x in v.split(",") if x.strip()]
        return [str(x).strip() for x in v if str(x).strip()]

    cves = [normalize_cve(c) for c in as_list(cve)]
    advisories = as_list(advisory)
    aware_utc = None
    clock = None
    if aware_at:
        aware_utc = fmt_utc(parse_iso(aware_at, "aware-at")[0])
        clock = compute_clock(
            kind, aware_at, fix_available_at=fix_available_at, notified_72h_at=notified_72h_at
        )

    product_label = " ".join(x for x in (product, product_version) if x) or PLACEHOLDER
    values: dict[str, str | None] = {
        "product": product_label if product else None,
        "member_states": member_states,
        "nature": summary,
        "measures_taken": mitigation_status,
        "user_measures": user_measures,
        "sensitivity": sensitivity,
        "description": summary if not severity else f"{summary or PLACEHOLDER} (severity: {severity})",
        "threat_actor": threat_actor,
        "fix_details": mitigation_status,
        "malicious_suspected": malicious_suspected,
        "initial_assessment": None,
        "root_cause": root_cause,
        "mitigation": mitigation_status,
    }

    stages = ["early-warning", "notification", "final"] if stage == "all" else [stage]
    sections = []
    for s in stages:
        title, basis, fields = _stage_fields(kind, s)
        sections.append({
            "stage": s,
            "title": title,
            "basis": basis,
            "fields": [
                {"key": key, "label": label, "value": values.get(key) or PLACEHOLDER}
                for key, label in fields
            ],
        })

    deadlines = None
    if clock:
        deadlines = [
            {"stage": d["stage"], "basis": d["basis"], "due_at_utc": d["due_at_utc"]}
            for d in clock["deadlines"]
        ]

    return {
        "tool": "remmap-cra-clock",
        "version": __version__,
        "command": "draft",
        "kind": kind,
        "notification_type": (
            "Actively exploited vulnerability (Art. 14(1))" if kind == "vulnerability"
            else "Severe incident having an impact on the security of the product with digital elements (Art. 14(3))"
        ),
        "header": {
            "product_name": product or PLACEHOLDER,
            "product_version": product_version or PLACEHOLDER,
            "aware_at_utc": aware_utc or PLACEHOLDER,
            "cve_ids": cves,
            "advisory_ids": advisories,
            "summary": summary or PLACEHOLDER,
        },
        "sections": sections,
        "deadlines": deadlines,
        "recipients": "CSIRT designated as coordinator and ENISA, simultaneously, via the single reporting platform (Art. 14(1), 14(3), 14(7)).",
        "user_information": "Inform impacted users, and where appropriate all users, under Art. 14(8).",
        "platform_note": PLATFORM_NOTE,
        "source_note": SOURCE_NOTE,
        "disclaimer": DISCLAIMER,
    }
