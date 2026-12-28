"""Optional AI & agent host event capture module ('remmap watch').

Off by default. Captures user-selected LLM, agent, and AI-security events into
a local OCSF 1.3.0 + OTel GenAI JSONL file (and optional local syslog) so the
host's existing log/SIEM agent can consume them.

Explicit non-goals:
- No EDR, process blocking, or enforcement.
- No built-in alerting or remote log forwarding.
- No kernel collector or elevated privileges required.
"""

from __future__ import annotations

import hashlib
import json
import logging
import logging.handlers
import os
import platform
import signal
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from remmap import __version__
from remmap.doctor import run_doctor
from remmap.paths import remmap_home
from remmap.watch_logs import read_os_logs, scrub_obj, scrub_secrets


WATCH_OUTPUT_FORMATS = ("jsonl", "ocsf", "ecs", "cef", "leef")

_REMOTE_SCHEME_PREFIXES = ("http://", "https://", "tcp://", "udp://", "syslog://", "ws://", "wss://", "ftp://")


def validate_local_output_path(path_value: str | Path) -> Path:
    """Validate that a watch output target is strictly a local filesystem path (never remote)."""
    raw = str(path_value or "").strip()
    if not raw:
        raise ValueError("Output path cannot be empty.")
    low = raw.lower()
    if any(low.startswith(prefix) for prefix in _REMOTE_SCHEME_PREFIXES):
        raise ValueError(
            f"remmap watch is strictly local-only and refuses remote targets: {raw}"
        )
    return Path(raw).expanduser()


def _ocsf_sev_to_siem(sev_id: int) -> int:
    # OCSF 1=Info, 2=Low, 3=Medium, 4=High, 5=Critical -> SIEM 1..10
    return {5: 10, 4: 8, 3: 5, 2: 3, 1: 1}.get(int(sev_id or 1), 1)


def _ocsf_to_cef_event(ev: dict[str, Any]) -> str:
    from remmap.formatters import _cef_escape_ext, _cef_escape_header

    fi = ev.get("finding_info") or {}
    unm = ev.get("unmapped") or {}
    rule_id = str(fi.get("uid") or unm.get("remmap_category") or "remmap.watch")
    title = str(fi.get("title") or "RemMap Watch Event")
    sev = _ocsf_sev_to_siem(int(ev.get("severity_id", 1)))
    target = str(unm.get("target") or "")
    cat = str(unm.get("remmap_category") or "watch")
    owasp = unm.get("owasp") or []
    owasp_agentic = [t for t in owasp if str(t).startswith("ASI")]
    owasp_mcp = [t for t in owasp if str(t).startswith("MCP")]
    exts = [
        f"filePath={_cef_escape_ext(target)}",
        f"cs1={_cef_escape_ext(cat)}",
        "cs1Label=scanner",
    ]
    if owasp_agentic:
        exts.append(f"cs3={_cef_escape_ext(','.join(str(x) for x in owasp_agentic))}")
        exts.append("cs3Label=owasp_agentic")
    if owasp_mcp:
        exts.append(f"cs4={_cef_escape_ext(','.join(str(x) for x in owasp_mcp))}")
        exts.append("cs4Label=owasp_mcp")
    exts.append(f"msg={_cef_escape_ext(str(ev.get('message') or ''))}")
    return (
        f"CEF:0|RemMap|remmap|{_cef_escape_header(__version__)}|"
        f"{_cef_escape_header(rule_id)}|{_cef_escape_header(title)}|{sev}|"
        + " ".join(exts)
    )


def _ocsf_to_leef_event(ev: dict[str, Any]) -> str:
    from remmap.formatters import _leef_escape_header, _leef_escape_val

    fi = ev.get("finding_info") or {}
    unm = ev.get("unmapped") or {}
    rule_id = str(fi.get("uid") or unm.get("remmap_category") or "remmap.watch")
    sev = _ocsf_sev_to_siem(int(ev.get("severity_id", 1)))
    cat = str(unm.get("remmap_category") or "watch")
    target = str(unm.get("target") or "")
    ts = str(ev.get("time_dt") or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))
    owasp = unm.get("owasp") or []
    owasp_agentic = [t for t in owasp if str(t).startswith("ASI")]
    owasp_mcp = [t for t in owasp if str(t).startswith("MCP")]
    pairs = [
        f"devTime={_leef_escape_val(ts)}",
        f"sev={sev}",
        f"cat={_leef_escape_val(cat)}",
        "src=remmap.watch",
        f"resource={_leef_escape_val(target)}",
        f"msg={_leef_escape_val(str(ev.get('message') or ''))}",
    ]
    if owasp_agentic:
        pairs.append(f"owaspAgentic={_leef_escape_val(','.join(str(x) for x in owasp_agentic))}")
    if owasp_mcp:
        pairs.append(f"owaspMcp={_leef_escape_val(','.join(str(x) for x in owasp_mcp))}")
    return (
        f"LEEF:2.0|RemMap|remmap|{_leef_escape_header(__version__)}|"
        f"{_leef_escape_header(rule_id)}|\t|"
        + "\t".join(pairs)
    )


def format_watch_event(ev: dict[str, Any], fmt: str = "jsonl") -> str:
    """Format a single OCSF watch event as jsonl/ocsf, ecs, cef, or leef."""
    f = (fmt or "jsonl").strip().lower()
    if f in ("jsonl", "ocsf"):
        return json.dumps(ev, separators=(",", ":"))
    if f == "ecs":
        return json.dumps(_ocsf_to_ecs_event(ev), separators=(",", ":"))
    if f == "cef":
        return _ocsf_to_cef_event(ev)
    if f == "leef":
        return _ocsf_to_leef_event(ev)
    raise ValueError(f"Unsupported watch event format: {fmt}")


EVENT_CATEGORIES = (
    "agent_mcp_changes",
    "skill_prompt_config_changes",
    "model_runtime_activity",
    "tool_permission_changes",
    "security_rule_findings",
)

PRESETS: dict[str, dict[str, bool]] = {
    "minimal": {
        "agent_mcp_changes": True,
        "skill_prompt_config_changes": False,
        "model_runtime_activity": False,
        "tool_permission_changes": False,
        "security_rule_findings": True,
    },
    "standard": {
        "agent_mcp_changes": True,
        "skill_prompt_config_changes": True,
        "model_runtime_activity": True,
        "tool_permission_changes": True,
        "security_rule_findings": True,
    },
    "full": {
        "agent_mcp_changes": True,
        "skill_prompt_config_changes": True,
        "model_runtime_activity": True,
        "tool_permission_changes": True,
        "security_rule_findings": True,
    },
}


@dataclass
class WatchConfig:
    enabled: bool = False
    preset: str = "standard"
    interval_seconds: int = 300
    retention_days: int = 30
    strip_secrets: bool = True
    events: dict[str, bool] = field(default_factory=lambda: dict(PRESETS["standard"]))
    logs_enabled: bool = False
    windows_logs: list[str] = field(default_factory=lambda: ["sysmon", "eventlog"])
    linux_logs: list[str] = field(default_factory=lambda: ["auditd", "journald", "syslog", "sysmon-linux"])
    macos_logs: list[str] = field(default_factory=lambda: ["unified_log"])
    custom_paths: list[str] = field(default_factory=list)
    ocsf_jsonl_path: str = ""
    ecs_jsonl_path: str = ""
    local_syslog: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "preset": self.preset,
            "interval_seconds": self.interval_seconds,
            "retention_days": self.retention_days,
            "strip_secrets": self.strip_secrets,
            "events": dict(self.events),
            "logs": {
                "enabled": self.logs_enabled,
                "windows": list(self.windows_logs),
                "linux": list(self.linux_logs),
                "macos": list(self.macos_logs),
                "custom_paths": list(self.custom_paths),
            },
            "output": {
                "ocsf_jsonl_path": self.ocsf_jsonl_path,
                "ecs_jsonl_path": self.ecs_jsonl_path,
                "local_syslog": self.local_syslog,
            },
        }


def default_watch_config_path(home_dir: str | Path | None = None) -> Path:
    return remmap_home(home_dir) / "watch.toml"


def default_ocsf_path(home_dir: str | Path | None = None) -> Path:
    return remmap_home(home_dir) / "watch" / "ai-events.ocsf.jsonl"


def _parse_toml_text(text: str) -> dict[str, Any]:
    try:
        import tomllib  # Python 3.11+

        return tomllib.loads(text)
    except ImportError:
        pass

    # Minimal stdlib TOML parser for Python 3.10 covering watch.toml sections/values
    root: dict[str, Any] = {}
    cur = root
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            cur = root
            for part in section.split("."):
                cur = cur.setdefault(part, {})
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            if v.lower() == "true":
                cur[k] = True
            elif v.lower() == "false":
                cur[k] = False
            elif v.isdigit():
                cur[k] = int(v)
            elif v.startswith("[") and v.endswith("]"):
                try:
                    cur[k] = json.loads(v)
                except json.JSONDecodeError:
                    cur[k] = []
            elif (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
                cur[k] = v[1:-1]
            else:
                cur[k] = v
    return root


def load_watch_config(config_path: str | Path | None = None, *, home_dir: str | Path | None = None) -> WatchConfig:
    path = Path(config_path).expanduser().resolve() if config_path else default_watch_config_path(home_dir)
    cfg = WatchConfig(ocsf_jsonl_path=str(default_ocsf_path(home_dir)))
    if not path.is_file():
        return cfg

    try:
        raw = _parse_toml_text(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return cfg

    w = raw.get("watch", {}) if isinstance(raw.get("watch"), dict) else {}
    cfg.enabled = bool(w.get("enabled", cfg.enabled))
    preset = str(w.get("preset", cfg.preset))
    if preset in PRESETS:
        cfg.preset = preset
        cfg.events = dict(PRESETS[preset])
    cfg.interval_seconds = max(10, int(w.get("interval_seconds", cfg.interval_seconds)))
    cfg.retention_days = max(1, int(w.get("retention_days", cfg.retention_days)))
    cfg.strip_secrets = bool(w.get("strip_secrets", cfg.strip_secrets))

    ev = w.get("events", {})
    if isinstance(ev, dict):
        for cat in EVENT_CATEGORIES:
            if cat in ev:
                cfg.events[cat] = bool(ev[cat])

    lg = w.get("logs", {})
    if isinstance(lg, dict):
        cfg.logs_enabled = bool(lg.get("enabled", cfg.logs_enabled))
        for key, attr in (
            ("windows", "windows_logs"),
            ("linux", "linux_logs"),
            ("macos", "macos_logs"),
            ("custom_paths", "custom_paths"),
        ):
            val = lg.get(key)
            if isinstance(val, list):
                setattr(cfg, attr, [str(x) for x in val])

    out = w.get("output", {})
    if isinstance(out, dict):
        if isinstance(out.get("ocsf_jsonl_path"), str) and out["ocsf_jsonl_path"].strip():
            cfg.ocsf_jsonl_path = str(Path(out["ocsf_jsonl_path"]).expanduser())
        if isinstance(out.get("ecs_jsonl_path"), str) and out["ecs_jsonl_path"].strip():
            cfg.ecs_jsonl_path = str(Path(out["ecs_jsonl_path"]).expanduser())
        cfg.local_syslog = bool(out.get("local_syslog", cfg.local_syslog))

    return cfg


def save_watch_config(cfg: WatchConfig, config_path: str | Path | None = None, *, home_dir: str | Path | None = None) -> Path:
    path = Path(config_path).expanduser().resolve() if config_path else default_watch_config_path(home_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# RemMap Watch configuration — optional AI & agent host event capture (off by default)",
        "[watch]",
        f"enabled = {'true' if cfg.enabled else 'false'}",
        f'preset = "{cfg.preset}"',
        f"interval_seconds = {cfg.interval_seconds}",
        f"retention_days = {cfg.retention_days}",
        f"strip_secrets = {'true' if cfg.strip_secrets else 'false'}",
        "",
        "[watch.events]",
    ]
    for cat in EVENT_CATEGORIES:
        lines.append(f"{cat} = {'true' if cfg.events.get(cat, False) else 'false'}")
    lines.extend(
        [
            "",
            "[watch.logs]",
            f"enabled = {'true' if cfg.logs_enabled else 'false'}",
            f"windows = {json.dumps(cfg.windows_logs)}",
            f"linux = {json.dumps(cfg.linux_logs)}",
            f"macos = {json.dumps(cfg.macos_logs)}",
            f"custom_paths = {json.dumps(cfg.custom_paths)}",
            "",
            "[watch.output]",
            f"ocsf_jsonl_path = {json.dumps(cfg.ocsf_jsonl_path)}",
            f"ecs_jsonl_path = {json.dumps(cfg.ecs_jsonl_path)}",
            f"local_syslog = {'true' if cfg.local_syslog else 'false'}",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _file_sha256(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()[:16]
    except OSError:
        return ""


def _build_ocsf_event(
    *,
    category: str,
    title: str,
    message: str,
    severity_id: int = 1,
    severity_name: str = "Informational",
    rule_id: str | None = None,
    target: str = "",
    atlas: list[str] | None = None,
    owasp: list[str] | None = None,
    otel_genai: dict[str, Any] | None = None,
    strip_secrets: bool = True,
) -> dict[str, Any]:
    now_ms = int(time.time() * 1000)
    ev: dict[str, Any] = {
        "class_uid": 2004,
        "class_name": "Detection Finding",
        "category_uid": 2,
        "category_name": "Findings",
        "activity_id": 1,
        "activity_name": "Create",
        "type_uid": 200401,
        "time": now_ms,
        "severity_id": severity_id,
        "severity": severity_name,
        "message": message,
        "metadata": {
            "version": "1.3.0",
            "product": {
                "name": "RemMap Watch",
                "vendor_name": "RemMap",
                "version": __version__,
            },
        },
        "device": {
            "hostname": platform.node(),
            "os": {"name": platform.system(), "type": platform.machine()},
        },
        "finding_info": {
            "uid": rule_id or f"WATCH-{category.upper()}",
            "title": title,
            "desc": message,
        },
        "resources": [{"name": target, "type": "ai_artifact"}] if target else [],
        "unmapped": {
            "remmap.event_category": category,
            "mitre_atlas": list(atlas or []),
            "owasp": list(owasp or []),
            "otel_genai": dict(otel_genai or {}),
        },
    }
    return scrub_obj(ev) if strip_secrets else ev



def _ocsf_to_ecs_event(ev: dict[str, Any]) -> dict[str, Any]:
    """Convert a local RemMap Watch OCSF event to Elastic Common Schema 8.11.0."""
    ts = ev.get("time_dt") or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    finding_info = ev.get("finding_info") if isinstance(ev.get("finding_info"), dict) else {}
    unmapped = ev.get("unmapped") if isinstance(ev.get("unmapped"), dict) else {}
    doc: dict[str, Any] = {
        "@timestamp": ts,
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "event",
            "category": ["configuration"],
            "type": ["change"],
            "module": "remmap.watch",
            "action": str(unmapped.get("watch_category") or ev.get("activity_name") or "watch"),
            "severity": int(ev.get("severity_id", 1)),
        },
        "rule": {
            "id": str(finding_info.get("uid") or "REM-WATCH"),
            "name": str(finding_info.get("title") or ev.get("message") or "RemMap Watch Event"),
        },
        "message": str(ev.get("message") or finding_info.get("title") or ""),
        "remmap": {
            "watch_category": unmapped.get("watch_category"),
            "severity": ev.get("severity"),
            "ocsf_class_uid": ev.get("class_uid"),
            "details": unmapped,
        },
    }
    if isinstance(unmapped.get("path"), str) and unmapped["path"]:
        doc["file"] = {"path": unmapped["path"]}
    return doc


def _emit_local_syslog(events: list[dict[str, Any]], *, fallback_path: Path | None = None) -> str | None:
    if not events:
        return None
    address: Any = ("127.0.0.1", 514)
    for sock in ("/var/run/syslog", "/dev/log"):
        if os.path.exists(sock):
            address = sock
            break
    logger = logging.getLogger("remmap.watch.syslog")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    try:
        handler = logging.handlers.SysLogHandler(address=address)
    except OSError as exc:
        if fallback_path is not None:
            fallback_path.parent.mkdir(parents=True, exist_ok=True)
            with open(fallback_path, "a", encoding="utf-8") as fh:
                for ev in events:
                    fh.write(f"<134>remmap-watch {json.dumps(ev, separators=(',', ':'))}\n")
            return f"local_syslog daemon unavailable ({exc}); wrote {fallback_path}"
        return f"local_syslog unavailable ({exc})"
    try:
        logger.addHandler(handler)
        for ev in events:
            logger.info("remmap-watch %s", json.dumps(ev, separators=(",", ":")))
    finally:
        logger.removeHandler(handler)
        handler.close()
    return None


def _cap_jsonl_size(path: Path, max_bytes: int) -> None:
    if not path.is_file():
        return
    try:
        if path.stat().st_size <= max_bytes:
            return
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        kept: list[str] = []
        size = 0
        for line in reversed(lines):
            encoded = (line + "\n").encode("utf-8")
            if size + len(encoded) > max_bytes:
                break
            kept.append(line)
            size += len(encoded)
        kept.reverse()
        path.write_text(("\n".join(kept) + ("\n" if kept else "")), encoding="utf-8")
    except OSError:
        return


def _prune_old_jsonl(path: Path, retention_days: int) -> int:
    if not path.is_file():
        return 0
    cutoff_ms = int((datetime.now(timezone.utc) - timedelta(days=retention_days)).timestamp() * 1000)
    kept: list[str] = []
    pruned = 0
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                ev = json.loads(line)
                if int(ev.get("time", cutoff_ms)) >= cutoff_ms:
                    kept.append(line)
                else:
                    pruned += 1
            except (json.JSONDecodeError, ValueError, TypeError):
                kept.append(line)
        if pruned > 0:
            path.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
    except OSError:
        return 0
    return pruned


def run_watch_once(
    target: str | Path = ".",
    *,
    config_path: str | Path | None = None,
    home_dir: str | Path | None = None,
    include_user_harnesses: bool = True,
    offline: bool = False,
    out_path: str | Path | None = None,
    out_format: str = "jsonl",
) -> dict[str, Any]:
    """Capture a single read-only AI event snapshot, diff against state, and write local OCSF JSONL."""
    cfg = load_watch_config(config_path, home_dir=home_dir)
    ocsf_path = Path(cfg.ocsf_jsonl_path).expanduser()
    state_path = ocsf_path.parent / "state.json"

    prev_state: dict[str, Any] = {}
    if state_path.is_file():
        try:
            prev_state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            prev_state = {}

    doc = run_doctor(
        target,
        home_dir=home_dir,
        include_user_harnesses=include_user_harnesses,
        offline=offline,
    )

    events: list[dict[str, Any]] = []
    new_state: dict[str, Any] = {
        "harnesses": {},
        "prompts": {},
        "runtimes": {},
        "permissions": {},
        "findings": [],
        "log_hits": [],
        "log_offsets": dict(prev_state.get("log_offsets") or {}),
    }

    # 1. agent_mcp_changes & tool_permission_changes
    for h in doc.harnesses:
        hp = Path(h.path)
        digest = _file_sha256(hp)
        new_state["harnesses"][h.path] = {"sha": digest, "mcp_servers": h.mcp_servers}
        old = prev_state.get("harnesses", {}).get(h.path)
        if cfg.events.get("agent_mcp_changes") and (old is None or old != new_state["harnesses"][h.path]):
            action = "discovered" if old is None else "modified"
            events.append(
                _build_ocsf_event(
                    category="agent_mcp_changes",
                    title=f"AI Harness / MCP Config {action.title()}",
                    message=f"{h.harness} config {action} at {h.path} ({h.mcp_servers} MCP server(s))",
                    target=h.path,
                    owasp=["MCP04"],
                    otel_genai={
                        "gen_ai.agent.name": h.harness,
                        "gen_ai.operation.name": f"mcp_config.{action}",
                    },
                    strip_secrets=cfg.strip_secrets,
                )
            )
        if cfg.events.get("tool_permission_changes") and ("settings" in hp.name.lower() or "config" in hp.name.lower()):
            new_state["permissions"][h.path] = digest
            old_perm = prev_state.get("permissions", {}).get(h.path)
            if old_perm is not None and old_perm != digest:
                events.append(
                    _build_ocsf_event(
                        category="tool_permission_changes",
                        title="AI Harness Permission / Settings Changed",
                        message=f"Harness settings changed at {h.path}",
                        severity_id=3,
                        severity_name="Medium",
                        target=h.path,
                        owasp=["ASI02"],
                        otel_genai={
                            "gen_ai.agent.name": h.harness,
                            "gen_ai.operation.name": "tool_permission.modified",
                        },
                        strip_secrets=cfg.strip_secrets,
                    )
                )

    # 2. skill_prompt_config_changes
    root = Path(target).resolve()
    prompt_names = ("SKILL.md", "CLAUDE.md", "AGENTS.md", ".cursorrules", ".windsurfrules", ".clinerules")
    if cfg.events.get("skill_prompt_config_changes") and root.exists():
        candidates = [root] if root.is_file() else [root / n for n in prompt_names if (root / n).is_file()]
        for p in candidates:
            digest = _file_sha256(p)
            key = str(p)
            new_state["prompts"][key] = digest
            old_p = prev_state.get("prompts", {}).get(key)
            if old_p is None or old_p != digest:
                action = "baseline" if old_p is None else "drift"
                events.append(
                    _build_ocsf_event(
                        category="skill_prompt_config_changes",
                        title=f"AI Skill / Prompt Instruction {action.title()}",
                        message=f"Instruction file {p.name} ({action}) sha={digest}",
                        severity_id=3 if action == "drift" else 1,
                        severity_name="Medium" if action == "drift" else "Informational",
                        target=key,
                        owasp=["ASI01"],
                        atlas=["AML.T0051"],
                        otel_genai={"gen_ai.operation.name": f"prompt_config.{action}"},
                        strip_secrets=cfg.strip_secrets,
                    )
                )

    # 3. model_runtime_activity
    if cfg.events.get("model_runtime_activity"):
        for rt in doc.runtime_report.runtimes:
            if not rt.reachable:
                continue
            loaded_names = sorted(m["name"] for m in rt.loaded_models)
            new_state["runtimes"][rt.name] = loaded_names
            old_rt = prev_state.get("runtimes", {}).get(rt.name)
            if old_rt is None or old_rt != loaded_names:
                events.append(
                    _build_ocsf_event(
                        category="model_runtime_activity",
                        title=f"Local Model Runtime Active ({rt.name})",
                        message=f"{rt.name} @ {rt.endpoint} loaded models: {', '.join(loaded_names) or 'none'}",
                        target=rt.endpoint,
                        otel_genai={
                            "gen_ai.system": rt.name,
                            "gen_ai.operation.name": "runtime.snapshot",
                        },
                        strip_secrets=cfg.strip_secrets,
                    )
                )

    # 4. security_rule_findings — emit only new fingerprints so polling stays quiet
    prev_findings = set(prev_state.get("findings") or [])
    current_findings: list[str] = []
    if cfg.events.get("security_rule_findings"):
        for f in doc.all_findings():
            fingerprint = f"{f.rule_id}|{f.target}|{f.line}|{f.message}"
            current_findings.append(fingerprint)
            if fingerprint in prev_findings:
                continue
            owasp_tags = [*f.owasp_agentic, *f.owasp_mcp]
            events.append(
                _build_ocsf_event(
                    category="security_rule_findings",
                    title=f.title,
                    message=f.message,
                    severity_id=f.severity.ocsf_severity_id,
                    severity_name=f.severity.ocsf_severity_name,
                    rule_id=f.rule_id,
                    target=f"{f.target}:{f.line}",
                    atlas=list(f.mitre_atlas),
                    owasp=owasp_tags,
                    otel_genai={
                        "gen_ai.operation.name": f"remmap.{f.scanner}",
                        "gen_ai.tool.name": f.rule_id,
                    },
                    strip_secrets=cfg.strip_secrets,
                )
            )
    new_state["findings"] = current_findings

    # 5. Opt-in existing OS logs
    log_summary, new_offsets = read_os_logs(
        enabled=cfg.logs_enabled,
        windows_sources=cfg.windows_logs,
        linux_sources=cfg.linux_logs,
        macos_sources=cfg.macos_logs,
        custom_paths=cfg.custom_paths,
        window_seconds=cfg.interval_seconds,
        strip_secrets=cfg.strip_secrets,
        file_offsets=dict(prev_state.get("log_offsets") or {}),
    )
    new_state["log_offsets"] = new_offsets
    prev_log_hits = set(prev_state.get("log_hits") or [])
    current_log_hits: list[str] = []
    for hit in log_summary.hits:
        fingerprint = hashlib.sha256(f"{hit.source}|{hit.message}".encode("utf-8")).hexdigest()[:24]
        current_log_hits.append(fingerprint)
        if fingerprint in prev_log_hits:
            continue
        events.append(
            _build_ocsf_event(
                category="model_runtime_activity",
                title=f"Host Log AI Activity ({hit.source})",
                message=hit.message,
                target=hit.source,
                otel_genai={
                    "gen_ai.operation.name": "os_log.ai_event",
                    "remmap.log_source": hit.source,
                },
                strip_secrets=cfg.strip_secrets,
            )
        )
    # Keep a bounded fingerprint window so journald/unified-log re-reads stay quiet.
    merged_hits = list(dict.fromkeys([*(prev_state.get("log_hits") or []), *current_log_hits]))
    new_state["log_hits"] = merged_hits[-2000:]

    ocsf_path.parent.mkdir(parents=True, exist_ok=True)
    with open(ocsf_path, "a", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, separators=(",", ":")) + "\n")

    pruned = _prune_old_jsonl(ocsf_path, cfg.retention_days)
    _cap_jsonl_size(ocsf_path, max_bytes=8 * 1024 * 1024)

    ecs_written = 0
    if cfg.ecs_jsonl_path:
        ecs_path = Path(cfg.ecs_jsonl_path).expanduser()
        ecs_path.parent.mkdir(parents=True, exist_ok=True)
        with open(ecs_path, "a", encoding="utf-8") as efh:
            for ev in events:
                efh.write(json.dumps(_ocsf_to_ecs_event(ev), separators=(",", ":")) + "\n")
                ecs_written += 1
        _prune_old_jsonl(ecs_path, cfg.retention_days)
        _cap_jsonl_size(ecs_path, max_bytes=8 * 1024 * 1024)
    state_path.write_text(json.dumps(new_state, indent=2) + "\n", encoding="utf-8")

    norm_fmt = (out_format or "jsonl").strip().lower()
    if norm_fmt not in WATCH_OUTPUT_FORMATS:
        norm_fmt = "jsonl"
    formatted_lines = [format_watch_event(ev, norm_fmt) for ev in events]

    out_file_written: str | None = None
    if out_path is not None and str(out_path).strip():
        local_out = validate_local_output_path(out_path)
        local_out.parent.mkdir(parents=True, exist_ok=True)
        with open(local_out, "a", encoding="utf-8") as ofh:
            for line in formatted_lines:
                ofh.write(line + "\n")
        _cap_jsonl_size(local_out, max_bytes=8 * 1024 * 1024)
        out_file_written = str(local_out)

    syslog_warn: str | None = None
    if cfg.local_syslog:
        syslog_warn = _emit_local_syslog(events, fallback_path=ocsf_path.with_suffix(".syslog"))

    return {
        "ok": True,
        "enabled": cfg.enabled,
        "events_written": len(events),
        "events_pruned": pruned,
        "ocsf_jsonl_path": str(ocsf_path),
        "ecs_jsonl_path": cfg.ecs_jsonl_path or None,
        "ecs_events_written": ecs_written,
        "out_path": out_file_written,
        "out_format": norm_fmt,
        "formatted_events": formatted_lines,
        "local_syslog": cfg.local_syslog,
        "syslog_warning": syslog_warn,
        "os_logs_read": log_summary.sources_read,
        "os_log_fallbacks": log_summary.fallbacks,
        "capabilities": {
            "can_see": [
                "local harness and MCP config files",
                "instruction files in the selected repository",
                "reachable localhost LLM runtimes",
                "new RemMap security findings",
                "opt-in existing OS logs matching AI keywords",
            ],
            "cannot_see": [
                "kernel, process, or network activity not already present in readable logs",
                "other users, remote hosts, or encrypted application stores",
                "rotated, truncated, or privileged logs the current user cannot read",
            ],
            "not_edr": True,
            "remote_forwarding": False,
        },
    }


def run_watch_loop(
    target: str | Path = ".",
    *,
    config_path: str | Path | None = None,
    home_dir: str | Path | None = None,
    max_cycles: int | None = None,
    include_user_harnesses: bool = True,
    offline: bool = False,
    out_path: str | Path | None = None,
    out_format: str = "jsonl",
) -> dict[str, Any]:
    """Run local watch polling loop (foreground, SIGINT/SIGTERM safe)."""
    cfg = load_watch_config(config_path, home_dir=home_dir)
    if not cfg.enabled and max_cycles is None:
        return {
            "ok": False,
            "error": "remmap watch is disabled. Enable it first with: remmap watch enable --preset standard",
        }

    stop = False

    def _handle_stop(_sig: int, _frame: Any) -> None:
        nonlocal stop
        stop = True

    old_int = signal.getsignal(signal.SIGINT)
    old_term = signal.getsignal(signal.SIGTERM)
    try:
        signal.signal(signal.SIGINT, _handle_stop)
        signal.signal(signal.SIGTERM, _handle_stop)
    except ValueError:
        pass

    cycles = 0
    total_events = 0
    last: dict[str, Any] = {}
    try:
        while not stop:
            last = run_watch_once(
                target,
                config_path=config_path,
                home_dir=home_dir,
                include_user_harnesses=include_user_harnesses,
                offline=offline,
                out_path=out_path,
                out_format=out_format,
            )
            cycles += 1
            total_events += int(last.get("events_written", 0))
            if max_cycles is not None and cycles >= max_cycles:
                break
            for _ in range(cfg.interval_seconds):
                if stop:
                    break
                time.sleep(1.0)
    finally:
        try:
            signal.signal(signal.SIGINT, old_int)
            signal.signal(signal.SIGTERM, old_term)
        except ValueError:
            pass

    return {
        "ok": True,
        "cycles": cycles,
        "total_events_written": total_events,
        "ocsf_jsonl_path": last.get("ocsf_jsonl_path", cfg.ocsf_jsonl_path),
    }


def format_watch_status_text(cfg: WatchConfig, config_path: Path) -> str:
    enabled_cats = [k for k in EVENT_CATEGORIES if cfg.events.get(k)]
    lines = [
        "RemMap Watch — Optional AI & Agent Host Event Capture",
        "=" * 54,
        f"Status: {'ENABLED' if cfg.enabled else 'DISABLED (off by default)'}",
        f"Preset: {cfg.preset} | Interval: {cfg.interval_seconds}s | Retention: {cfg.retention_days}d",
        f"Secret Scrubbing: {'ON' if cfg.strip_secrets else 'OFF'}",
        f"Config File: {config_path}",
        f"Local OCSF JSONL Output: {cfg.ocsf_jsonl_path}",
        f"Local Syslog Output: {'ENABLED' if cfg.local_syslog else 'DISABLED'}",
        f"Opt-in OS Log Readers: {'ENABLED' if cfg.logs_enabled else 'DISABLED'}",
        f"Monitored AI Event Categories ({len(enabled_cats)}/{len(EVENT_CATEGORIES)}):",
    ]
    for cat in EVENT_CATEGORIES:
        mark = "ON " if cfg.events.get(cat) else "OFF"
        lines.append(f"  [{mark}] {cat}")
    lines.extend(
        [
            "",
            "What Watch can see:",
            "  - Local harness/MCP config files, instruction files, and reachable localhost runtimes",
            "  - New RemMap security findings on the selected repository",
            "  - Opt-in OS logs that already exist and match AI/LLM/agent keywords",
            "What Watch cannot see:",
            "  - Kernel, process, or network activity unless an existing OS log already recorded it",
            "  - Other users' home directories, remote hosts, or encrypted application stores",
            "  - Events after a log source is rotated, truncated, or unreadable without privilege",
            "Watch is not an EDR: it does not block processes, enforce policy, or forward logs remotely.",
        ]
    )
    return "\n".join(lines) + "\n"
