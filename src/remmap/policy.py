"""Baseline, suppression, .remmapignore, and .remmap.toml policy engine."""

from __future__ import annotations

import fnmatch
import hashlib
import json
try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10 fallback (zero-dependency)
    tomllib = None  # type: ignore[assignment]


def _parse_simple_toml(text: str) -> dict[str, Any]:
    """Minimal zero-dependency TOML subset parser for Python 3.10 (.remmap.toml)."""
    import ast
    root: dict[str, Any] = {}
    current: dict[str, Any] = root
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            current = root.setdefault(sec, {})
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            key = k.strip().strip('"').strip("'")
            val_s = v.strip()
            try:
                current[key] = ast.literal_eval(val_s)
            except (SyntaxError, ValueError):
                current[key] = val_s.strip('"').strip("'")
    return root
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from remmap import __version__
from remmap.models import Finding, ScanResult

BASELINE_SCHEMA = "remmap-baseline-v1"
DEFAULT_CONFIG_NAMES = (".remmap.toml", "remmap.toml")
DEFAULT_IGNORE_NAME = ".remmapignore"


@dataclass
class RemMapPolicy:
    """Merged scan policy from .remmap.toml, .remmapignore, and CLI flags."""

    ignore_rules: set[str] = field(default_factory=set)
    exclude_patterns: list[str] = field(default_factory=list)
    baseline_path: str | None = None
    fail_on: str | None = None
    config_source: str | None = None


def finding_fingerprint(finding: Finding) -> str:
    """Stable line-independent fingerprint for baseline matching."""
    norm_target = finding.target.replace("\\", "/").lstrip("./")
    anchor = (finding.evidence or finding.message or finding.title).strip()
    raw = f"{finding.rule_id.upper()}|{norm_target}|{anchor}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _resolve_root(target: str) -> Path:
    p = Path(target)
    if p.exists():
        return p.parent.resolve() if p.is_file() else p.resolve()
    return Path.cwd().resolve()


def _parse_ignore_file(path: Path) -> list[str]:
    patterns: list[str] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return patterns
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def load_policy(
    target: str,
    *,
    config_path: str | None = None,
    no_config: bool = False,
    cli_ignore_rules: Iterable[str] = (),
    cli_exclude: Iterable[str] = (),
    cli_baseline: str | None = None,
) -> RemMapPolicy:
    """Load and merge .remmap.toml, .remmapignore, and CLI overrides."""
    policy = RemMapPolicy()
    root = _resolve_root(target)

    if not no_config:
        cfg_file: Path | None = None
        if config_path:
            cfg_file = Path(config_path)
            if not cfg_file.is_file():
                raise FileNotFoundError(f"Config file not found: {config_path}")
        else:
            for name in DEFAULT_CONFIG_NAMES:
                candidate = root / name
                if candidate.is_file():
                    cfg_file = candidate
                    break

        if cfg_file is not None:
            policy.config_source = str(cfg_file)
            raw_toml = cfg_file.read_text(encoding="utf-8")
            data = tomllib.loads(raw_toml) if tomllib is not None else _parse_simple_toml(raw_toml)
            section = data.get("scan") if isinstance(data.get("scan"), dict) else data
            if isinstance(section, dict):
                raw_ignore = section.get("ignore_rules") or section.get("ignore-rules") or []
                if isinstance(raw_ignore, list):
                    for item in raw_ignore:
                        s = str(item).strip().upper()
                        if s:
                            policy.ignore_rules.add(s)
                raw_excl = section.get("exclude") or []
                if isinstance(raw_excl, list):
                    for item in raw_excl:
                        s = str(item).strip()
                        if s:
                            policy.exclude_patterns.append(s)
                raw_base = section.get("baseline")
                if isinstance(raw_base, str) and raw_base.strip():
                    bp = Path(raw_base.strip())
                    policy.baseline_path = str(bp if bp.is_absolute() else (cfg_file.parent / bp))
                raw_fail = section.get("fail_on") or section.get("fail-on")
                if isinstance(raw_fail, str) and raw_fail.strip().lower() in ("critical", "high", "medium", "low", "none"):
                    policy.fail_on = raw_fail.strip().lower()

        ignore_file = root / DEFAULT_IGNORE_NAME
        if ignore_file.is_file():
            policy.exclude_patterns.extend(_parse_ignore_file(ignore_file))

    for item in cli_ignore_rules:
        for part in str(item).split(","):
            rid = part.strip().upper()
            if rid:
                policy.ignore_rules.add(rid)

    for pat in cli_exclude:
        s = str(pat).strip()
        if s:
            policy.exclude_patterns.append(s)

    if cli_baseline:
        policy.baseline_path = cli_baseline

    return policy


def _matches_exclude(target: str, patterns: list[str]) -> bool:
    if not patterns:
        return False
    norm = target.replace("\\", "/").lstrip("./")
    parts = [p for p in norm.split("/") if p]
    for raw_pat in patterns:
        pat = raw_pat.replace("\\", "/").lstrip("./")
        if not pat:
            continue
        if pat.endswith("/"):
            prefix = pat.rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/") or prefix in parts:
                return True
            continue
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(Path(norm).name, pat):
            return True
        if "/" in pat and pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
        if "/" not in pat and any(fnmatch.fnmatch(part, pat) for part in parts):
            return True
    return False


def load_baseline(path: str | Path) -> set[str]:
    """Load baseline fingerprints from a RemMap baseline JSON file."""
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("entries"), list):
        return {
            str(e["fingerprint"])
            for e in data["entries"]
            if isinstance(e, dict) and e.get("fingerprint")
        }
    if isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        return {str(fp) for fp in data["fingerprints"] if fp}
    raise ValueError(f"Unrecognized RemMap baseline format in {path}")


def write_baseline(result: ScanResult, path: str | Path) -> int:
    """Write deterministic baseline JSON for all findings in result."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    seen: dict[str, dict[str, Any]] = {}
    for f in result.findings:
        fp = finding_fingerprint(f)
        if fp not in seen:
            seen[fp] = {
                "fingerprint": fp,
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "target": f.target.replace("\\", "/").lstrip("./"),
                "title": f.title,
            }
    entries = sorted(seen.values(), key=lambda e: (e["rule_id"], e["target"], e["fingerprint"]))
    payload = {
        "schema": BASELINE_SCHEMA,
        "tool": "remmap",
        "version": __version__,
        "count": len(entries),
        "entries": entries,
    }
    p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return len(entries)


def apply_policy(
    result: ScanResult,
    policy: RemMapPolicy,
    *,
    baseline_fps: set[str] | None = None,
) -> ScanResult:
    """Filter findings by ignore_rules, exclude_patterns, and baseline fingerprints."""
    fps = baseline_fps or set()
    if not policy.ignore_rules and not policy.exclude_patterns and not fps:
        return result

    kept: list[Finding] = []
    suppressed = 0
    for f in result.findings:
        if f.rule_id.upper() in policy.ignore_rules:
            suppressed += 1
            continue
        if _matches_exclude(f.target, policy.exclude_patterns):
            suppressed += 1
            continue
        if fps and finding_fingerprint(f) in fps:
            suppressed += 1
            continue
        kept.append(f)

    result.findings = kept
    result.suppressed += suppressed
    return result
