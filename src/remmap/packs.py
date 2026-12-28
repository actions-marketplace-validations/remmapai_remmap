"""Bundled Security Packs (Semgrep, OPA Rego, Nuclei, Promptfoo) & Curated .remmap.toml Policy Profiles."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

_PACKS_DIR = Path(__file__).resolve().parent / "_packs"

PACK_CATALOG: dict[str, dict[str, Any]] = {
    "semgrep": {
        "name": "semgrep",
        "kind": "sast",
        "description": "Semgrep YAML rules for MCP & A2A agent security (OWASP Agentic / MCP Top 10).",
        "subdir": "semgrep",
    },
    "opa": {
        "name": "opa",
        "kind": "policy-as-code",
        "description": "Open Policy Agent (OPA) Rego policies for MCP/A2A configs and CVE advisory checks.",
        "subdir": "opa",
    },
    "nuclei": {
        "name": "nuclei",
        "kind": "dast",
        "description": "Nuclei YAML templates for exposed MCP/A2A endpoints, CORS wildcards, and OAuth PRM.",
        "subdir": "nuclei",
    },
    "promptfoo": {
        "name": "promptfoo",
        "kind": "eval",
        "description": "Promptfoo OWASP ASI red-team assertion pack and config template.",
        "subdir": "promptfoo",
    },
}

POLICY_PROFILES: dict[str, dict[str, Any]] = {
    "agent-strict": {
        "description": "Strict AI-agent, MCP, skill, telemetry, and red-team security gate.",
        "modules": ["ai-security", "finops", "redteam", "secrets"],
        "fail_on": "high",
    },
    "enterprise-compliance": {
        "description": "Enterprise governance profile with full 7-framework crosswalk, EU CRA, SBOM, IAM, and SIEM output.",
        "modules": ["ai-security", "infra", "supply-chain", "deps", "secrets", "compliance", "network"],
        "fail_on": "high",
    },
    "network-edge": {
        "description": "Network, BGP, firewall, DNS/DNSSEC, TLS, DMARC, RPKI, llms.txt, Schema.org, and AI crawl-log edge posture.",
        "modules": ["network", "infra"],
        "fail_on": "high",
    },
    "ci-fast": {
        "description": "Fast PR gate for AI configs, secrets, CI/CD, and containers.",
        "modules": ["ai-security", "secrets", "infra"],
        "fail_on": "critical",
    },
    "cra-readiness": {
        "description": "EU Cyber Resilience Act readiness: SBOM/VEX, licenses, compliance crosswalk, and secrets.",
        "modules": ["supply-chain", "compliance", "secrets", "ai-security"],
        "fail_on": "high",
    },
}


def list_packs() -> dict[str, Any]:
    packs = []
    for key, meta in PACK_CATALOG.items():
        d = _PACKS_DIR / meta["subdir"]
        files = sorted(str(p.relative_to(d)) for p in d.rglob("*") if p.is_file()) if d.exists() else []
        packs.append({**meta, "file_count": len(files), "files": files})
    profiles = [{"name": k, **v} for k, v in POLICY_PROFILES.items()]
    return {"packs": packs, "profiles": profiles}


def show_pack(name: str) -> dict[str, Any]:
    key = name.strip().lower()
    if key in PACK_CATALOG:
        meta = PACK_CATALOG[key]
        d = _PACKS_DIR / meta["subdir"]
        files = {}
        if d.exists():
            for p in sorted(d.rglob("*")):
                if p.is_file():
                    files[str(p.relative_to(d))] = p.read_text(encoding="utf-8", errors="replace")
        return {"type": "pack", **meta, "files": files}
    if key in POLICY_PROFILES:
        return {"type": "profile", "name": key, **POLICY_PROFILES[key], "toml": render_profile_toml(key)}
    raise ValueError(f"Unknown pack or profile {name!r}. Available: {', '.join(sorted([*PACK_CATALOG, *POLICY_PROFILES]))}")


def render_profile_toml(profile_name: str) -> str:
    key = profile_name.strip().lower()
    if key not in POLICY_PROFILES:
        raise ValueError(f"Unknown policy profile {profile_name!r}. Available: {', '.join(sorted(POLICY_PROFILES))}")
    p = POLICY_PROFILES[key]
    mods = ", ".join(f'"{m}"' for m in p["modules"])
    lines = [
        f"# RemMap policy profile: {key}",
        f"# {p['description']}",
        "[remmap]",
        f'fail_on = "{p["fail_on"]}"',
        f"modules = [{mods}]",
    ]
    return "\n".join(lines) + "\n"

def export_pack(name: str, destination: str | Path) -> list[str]:
    key = name.strip().lower()
    dest = Path(destination)
    dest.mkdir(parents=True, exist_ok=True)
    exported: list[str] = []
    if key == "all":
        for k in PACK_CATALOG:
            exported.extend(export_pack(k, dest / k))
        return exported
    if key in PACK_CATALOG:
        src = _PACKS_DIR / PACK_CATALOG[key]["subdir"]
        for p in sorted(src.rglob("*")):
            if p.is_file():
                rel = p.relative_to(src)
                out_p = dest / rel
                out_p.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, out_p)
                exported.append(str(out_p))
        return exported
    if key in POLICY_PROFILES:
        out_p = dest / ".remmap.toml"
        out_p.write_text(render_profile_toml(key), encoding="utf-8")
        return [str(out_p)]
    raise ValueError(f"Unknown pack or profile {name!r}.")
