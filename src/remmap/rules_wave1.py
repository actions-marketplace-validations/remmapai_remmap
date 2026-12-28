"""Wave 1 deep rule parity definitions (IAM, K8s/IaC/CFN/Helm/PQC, CI/CD, Container, API, SBOM, License)."""

from __future__ import annotations

from typing import Any

from remmap.models import RuleMetadata, Severity

# Standalone remmap-api-audit rules NOT already covered by flagship API001-API008.
# Flagship API001-API005 already cover standalone API001, API002, API003, API004, API005, API006, API017.
API_STANDALONE_TO_FLAGSHIP: dict[str, str] = {
    "API007": "API009",
    "API008": "API010",
    "API009": "API011",
    "API010": "API012",
    "API011": "API013",
    "API012": "API014",
    "API013": "API015",
    "API014": "API016",
    "API015": "API017",
    "API016": "API018",
    "API018": "API019",
    "API019": "API020",
    "API020": "API021",
    "API021": "API022",
    "API022": "API023",
    "API023": "API024",
    "API024": "API025",
    "API025": "API026",
    "API026": "API027",
    "API027": "API028",
    "API028": "API029",
    "API029": "API030",
    "API030": "API031",
    "API031": "API032",
    "API032": "API033",
    "API033": "API034",
    "API034": "API035",
    "API035": "API036",
}


def _norm_severity(raw: Any) -> Severity:
    val = str(getattr(raw, "value", raw) or "medium").strip().lower()
    mapping = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "error": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "warning": Severity.MEDIUM,
        "warn": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFO,
        "note": Severity.INFO,
    }
    return mapping.get(val, Severity.MEDIUM)


def _norm_cwe(obj: Any) -> tuple[str, ...]:
    cwe = getattr(obj, "cwe", None)
    if not cwe:
        return ()
    if isinstance(cwe, str):
        return (cwe,) if cwe.strip() else ()
    return tuple(str(x) for x in cwe if x)


def _iter_rules(rules_obj: Any):
    if isinstance(rules_obj, dict):
        for rid, r in sorted(rules_obj.items()):
            yield str(rid), r
    else:
        for r in rules_obj:
            rid = str(getattr(r, "id", getattr(r, "rule_id", "")))
            if rid:
                yield rid, r


def _build_wave1_rules() -> dict[str, RuleMetadata]:
    out: dict[str, RuleMetadata] = {}

    def _add(rule_id: str, scanner: str, r: Any) -> None:
        title = str(getattr(r, "title", getattr(r, "name", rule_id)))
        desc = str(getattr(r, "description", title))
        rem = str(getattr(r, "remediation", getattr(r, "recommendation", "Review and remediate per security best practices.")))
        out[rule_id] = RuleMetadata(
            rule_id=rule_id,
            scanner=scanner,
            title=title,
            description=desc,
            severity=_norm_severity(getattr(r, "severity", "medium")),
            remediation=rem,
            cwe=_norm_cwe(r),
        )

    # 1. IAM (22 rules: IAM001-IAM022)
    from remmap.scanners._iam_audit.rules import RULES as IAM_RULES
    for rid, r in _iter_rules(IAM_RULES):
        _add(rid, "iam", r)

    # 2. K8s / IaC / CFN / Helm / PQC (55 rules; skip DCK001-DCK010 covered by CTR001-CTR024)
    from remmap.scanners._k8s_iac_audit.rules import RULES as K8S_RULES
    for rid, r in _iter_rules(K8S_RULES):
        if rid.startswith("DCK"):
            continue
        _add(rid, "k8s_iac", r)

    # 3. CI/CD (36 rules: CI001-CI036)
    from remmap.scanners._ci_audit.rules import RULES as CI_RULES
    for rid, r in _iter_rules(CI_RULES):
        _add(rid, "ci", r)

    # 4. Container (24 rules: CTR001-CTR024)
    from remmap.scanners._container_audit.rules import RULES as CTR_RULES
    for rid, r in _iter_rules(CTR_RULES):
        _add(rid, "container", r)

    # 5. API (28 additional rules: API009-API036)
    from remmap.scanners._api_audit.rules import RULES as API_RULES
    api_map = dict(_iter_rules(API_RULES))
    for old_id, new_id in sorted(API_STANDALONE_TO_FLAGSHIP.items(), key=lambda kv: kv[1]):
        if old_id in api_map:
            _add(new_id, "api", api_map[old_id])

    # 6. SBOM Validator (24 granular rules: SBOM001-SBOM024)
    from remmap.scanners._sbom_validator.rules import RULES as SBOM_RULES
    for rid, r in _iter_rules(SBOM_RULES):
        _add(rid, "sbom", r)

    # 7. License Audit (19 rules: LIC001-LIC019)
    from remmap.scanners._license_audit.rules import RULES as LIC_RULES
    for rid, r in _iter_rules(LIC_RULES):
        _add(rid, "license", r)

    return out


WAVE1_RULES: dict[str, RuleMetadata] = _build_wave1_rules()
