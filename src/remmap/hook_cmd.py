"""PreToolUse harness hook handler ('remmap hook pre-tool-use').

Reads a JSON payload on stdin (Claude Code, Codex, Cursor, or generic tool-call JSON),
evaluates it offline via remmap.embed.check_tool_call, and writes a structured
JSON allow/deny decision to stdout.

Defaults to 'observe' mode (exit 0, logs warning without blocking).
In 'enforce' mode, denied tool calls emit a deny payload and exit with code 2.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, TextIO

from remmap.embed import Decision, Policy, check_tool_call, redact_secrets


def _extract_tool_payload(payload: dict[str, Any]) -> tuple[str, Any, str | None]:
    """Normalize Claude Code / Codex / Cursor / generic PreToolUse JSON payloads."""
    tool_name = str(
        payload.get("tool_name")
        or payload.get("toolName")
        or payload.get("tool")
        or payload.get("name")
        or ""
    ).strip()
    tool_input = (
        payload.get("tool_input")
        if "tool_input" in payload
        else payload.get("toolInput")
        if "toolInput" in payload
        else payload.get("arguments")
        if "arguments" in payload
        else payload.get("input")
    )
    server_name_raw = payload.get("server_name") or payload.get("serverName") or payload.get("mcp_server")
    server_name = str(server_name_raw).strip() if isinstance(server_name_raw, str) and server_name_raw.strip() else None
    return tool_name, tool_input, server_name


def _append_hook_log(log_file: str | None, decision: Decision, tool_name: str) -> None:
    if not log_file:
        return
    try:
        p = Path(log_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "ts": round(time.time(), 3),
            "event": "hook.pre-tool-use",
            "tool": tool_name,
            "verdict": decision.verdict,
            "mode": decision.mode,
            "policy_rule": decision.policy_rule,
            "reason": redact_secrets(decision.reason, max_chars=300),
            "rule_ids": [f.rule_id for f in decision.findings],
            "latency_ms": round(decision.latency_ms, 3),
        }
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def evaluate_pre_tool_use(
    raw_stdin: str,
    *,
    policy_path: str | None = None,
    mode: str | None = None,
    log_file: str | None = None,
    cwd: str = ".",
) -> tuple[dict[str, Any], int]:
    """Evaluate a PreToolUse JSON string and return (response_dict, exit_code)."""
    pol = Policy.load(cwd, config_path=policy_path) if policy_path else Policy.load(cwd)
    if mode:
        pol.runtime.mode = mode.strip().lower()
        pol.runtime.__post_init__()
    effective_log = log_file or pol.runtime.log_file

    raw = (raw_stdin or "").strip()
    if not raw:
        decision = Decision(
            verdict="deny" if pol.runtime.on_error == "deny" else "allow",
            reason="Empty stdin payload.",
            policy_rule=f"runtime.on_error={pol.runtime.on_error}",
            mode=pol.runtime.mode,
        )
        return _format_hook_response(decision), (2 if decision.verdict == "deny" else 0)

    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("Hook payload must be a JSON object.")
    except (json.JSONDecodeError, ValueError) as exc:
        verdict = "deny" if pol.runtime.on_error == "deny" else "warn"
        decision = Decision(
            verdict=verdict,
            reason=f"Invalid hook JSON input: {exc}",
            policy_rule=f"runtime.on_error={pol.runtime.on_error}",
            mode=pol.runtime.mode,
        )
        return _format_hook_response(decision), (2 if decision.verdict == "deny" else 0)

    tool_name, tool_input, server_name = _extract_tool_payload(payload)
    decision = check_tool_call(tool_name, tool_input, server_name=server_name, policy=pol)
    _append_hook_log(effective_log, decision, tool_name)
    return _format_hook_response(decision), (2 if decision.verdict == "deny" else 0)


def _format_hook_response(decision: Decision) -> dict[str, Any]:
    """Format a Claude Code / harness-compatible PreToolUse JSON decision."""
    perm = "deny" if decision.verdict == "deny" else "allow"
    out: dict[str, Any] = {
        "verdict": decision.verdict,
        "allowed": decision.allowed,
        "mode": decision.mode,
        "reason": decision.reason,
        "policy_rule": decision.policy_rule,
        "findings": [f.to_dict() for f in decision.findings],
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": perm,
            "permissionDecisionReason": decision.reason,
        },
    }
    if decision.verdict == "deny":
        out["decision"] = "block"
    elif decision.verdict == "warn":
        out["systemMessage"] = f"RemMap warning ({decision.mode}): {decision.reason}"
    return out


def run_pre_tool_use_hook(
    *,
    policy_path: str | None = None,
    mode: str | None = None,
    log_file: str | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """CLI entrypoint for 'remmap hook pre-tool-use'."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    raw = in_stream.read()
    resp, code = evaluate_pre_tool_use(
        raw,
        policy_path=policy_path,
        mode=mode,
        log_file=log_file,
    )
    out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
    out_stream.flush()
    return code
