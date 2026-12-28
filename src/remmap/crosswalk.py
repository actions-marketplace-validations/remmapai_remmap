"""Flagship Multi-Framework AI Security Crosswalk, Regulatory Citation Checker & Drift Engine."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from remmap.scanners._crosswalk import advisory_tagger as _cw_adv
from remmap.scanners._crosswalk import citations as _cw_cit
from remmap.scanners._crosswalk import store as _cw_store

_DATA_DIR = Path(__file__).resolve().parent / "scanners" / "_crosswalk" / "_data"


def load_crosswalk_data() -> dict[str, Any]:
    return json.loads((_DATA_DIR / "crosswalk.json").read_text(encoding="utf-8"))


def load_drift_report() -> dict[str, Any]:
    return json.loads((_DATA_DIR / "drift-report.json").read_text(encoding="utf-8"))


def load_stix_bundle() -> dict[str, Any]:
    return json.loads((_DATA_DIR / "crosswalk.stix.json").read_text(encoding="utf-8"))


def lookup_crosswalk(query: str) -> dict[str, Any]:
    st = _cw_store.CrosswalkStore.from_dir(_DATA_DIR)
    return st.lookup_id(query)


def map_crosswalk(from_framework: str, entry_id: str, to_framework: str | None = None) -> dict[str, Any]:
    st = _cw_store.CrosswalkStore.from_dir(_DATA_DIR)
    return st.map_between(from_framework, entry_id, to_framework)


def audit_regulatory_citations(framework: str | None = None) -> dict[str, Any]:
    cw = load_crosswalk_data()
    cat = _cw_cit.load_regulatory_catalog(_DATA_DIR)
    return _cw_cit.audit_regulatory_citations(cw, cat, framework_filter=framework)


def lookup_regulatory_citation(framework: str, citation_id: str) -> dict[str, Any]:
    cat = _cw_cit.load_regulatory_catalog(_DATA_DIR)
    return _cw_cit.lookup_regulatory_citation(cat, framework, citation_id)


def tag_advisory_text(title: str, description: str, advisory_id: str = "ADV-0001") -> dict[str, Any]:
    cw = load_crosswalk_data()
    valid_atlas = set(cw.get("atlas_techniques", {}).keys()) or {
        m.get("atlas_id", "") for m in cw.get("mappings", []) if m.get("atlas_id")
    }
    atlas_ver = str(cw.get("atlas_version", "v6"))
    tag = _cw_adv.tag_advisory(
        {"id": advisory_id, "title": title, "description": description},
        valid_atlas_ids=valid_atlas,
        atlas_version=atlas_ver,
        checked_at="2026-12-28T00:00:00Z",
    )
    return tag.to_dict() if hasattr(tag, "to_dict") else vars(tag)
