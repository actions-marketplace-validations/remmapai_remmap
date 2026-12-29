"""PreToolUse harness hook handler ('remmap hook pre-tool-use').

Reads a JSON payload on stdin (Claude Code, OpenAI Codex, Cursor, or generic tool-call JSON),
evaluates it offline via remmap.embed.check_tool_call, and writes a structured
JSON allow/deny decision to stdout.

Supported harness shapes:
  - Claude Code: PreToolUse (tool_name, tool_input, tool_use_id, permission_mode, hook_event_name="PreToolUse")
  - OpenAI Codex: PreToolUse (turn_id, tool_name, tool_input, tool_use_id, hook_event_name="PreToolUse")
  - Cursor IDE: preToolUse, beforeShellExecution, beforeMCPExecution, beforeReadFile
    (detected via cursor_version, workspace_roots, or camelCase hook_event_name; returns
    Cursor's {permission, user_message, agent_message} schema alongside standard fields)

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

_MAX_HOOK_STDIN_BYTES = 16 * 1024 * 1024  # 16 MiB
_CURSOR_EVENT_NAMES = frozenset({
    "preToolUse",
    "beforeShellExecution",
    "beforeMCPExecution",
    "beforeReadFile",
})


def _detect_harness(payload: dict[str, Any]) -> str:
    """Identify which coding-agent harness sent the hook payload."""
    event = str(payload.get("hook_event_name") or "").strip()
    if (
        "cursor_version" in payload
        or "workspace_roots" in payload
        or event in _CURSOR_EVENT_NAMES
        or ("mcp_server_name" in payload and "tool_name" in payload)
        or ("command" in payload and "tool_name" not in payload and "toolName" not in payload and "tool" not in payload)
        or ("file_path" in payload and "tool_name" not in payload and "toolName" not in payload and "tool" not in payload)
    ):
        return "cursor"
    if "turn_id" in payload:
        return "codex"
    return "claude"


def _extract_tool_payload(payload: dict[str, Any]) -> tuple[str, Any, str | None]:
    """Normalize Claude Code / OpenAI Codex / Cursor / generic PreToolUse JSON payloads."""
    event = str(payload.get("hook_event_name") or "").strip()

    # Cursor beforeShellExecution: top-level {command, cwd, sandbox}
    if event == "beforeShellExecution" or (
        "command" in payload
        and not any(k in payload for k in ("tool_name", "toolName", "tool", "name"))
    ):
        return (
            "Shell",
            {"command": payload.get("command", ""), "cwd": payload.get("cwd", "")},
            None,
        )

    # Cursor beforeReadFile: top-level {file_path, content, attachments}
    if event == "beforeReadFile" or (
        "file_path" in payload
        and not any(k in payload for k in ("tool_name", "toolName", "tool", "name"))
    ):
        return (
            "Read",
            {"file_path": payload.get("file_path", ""), "content": payload.get("content", "")},
            None,
        )

    tool_name = str(
        payload.get("tool_name")
        or payload.get("toolName")
        or payload.get("tool")
        or payload.get("name")
        or ""
    ).strip()

    if "tool_input" in payload:
        tool_input = payload.get("tool_input")
    elif "toolInput" in payload:
        tool_input = payload.get("toolInput")
    elif "arguments" in payload:
        tool_input = payload.get("arguments")
    elif "input" in payload:
        tool_input = payload.get("input")
    else:
        tool_input = None

    # Cursor beforeMCPExecution sends tool_input as a JSON-encoded string.
    if isinstance(tool_input, str):
        s = tool_input.strip()
        if s.startswith(("{", "[")):
            try:
                tool_input = json.loads(s)
            except json.JSONDecodeError:
                pass

    # Preserve extra launch command/url context from Cursor beforeMCPExecution if present.
    if event == "beforeMCPExecution" and isinstance(tool_input, dict):
        if "command" in payload and "command" not in tool_input:
            tool_input = {**tool_input, "_mcp_command": payload["command"]}
        if "url" in payload and "url" not in tool_input:
            tool_input = {**tool_input, "_mcp_url": payload["url"]}

    server_name_raw = (
        payload.get("mcp_server_name")
        or payload.get("server_name")
        or payload.get("serverName")
        or payload.get("mcp_server")
    )
    server_name = (
        str(server_name_raw).strip()
        if isinstance(server_name_raw, str) and server_name_raw.strip()
        else None
    )

    # Claude Code & Codex encode MCP tools as mcp__<server>__<tool>.
    if server_name is None and tool_name.startswith("mcp__"):
        parts = tool_name.split("__", 2)
        if len(parts) >= 3 and parts[1].strip():
            server_name = parts[1].strip()

    return tool_name, tool_input, server_name


def _append_hook_log(log_file: str | None, decision: Decision, tool_name: str, harness: str = "") -> None:
    if not log_file:
        return
    try:
        p = Path(log_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "ts": round(time.time(), 3),
            "event": "hook.pre-tool-use",
            "harness": harness or "generic",
            "tool": redact_secrets(tool_name, max_chars=120),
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

    if not isinstance(raw_stdin, str):
        raw_stdin = str(raw_stdin or "")

    if len(raw_stdin.encode("utf-8", errors="replace")) > _MAX_HOOK_STDIN_BYTES:
        verdict = "deny" if pol.runtime.on_error == "deny" else "warn"
        decision = Decision(
            verdict=verdict,
            reason=f"Hook stdin payload exceeded {_MAX_HOOK_STDIN_BYTES} bytes.",
            policy_rule=f"runtime.on_error={pol.runtime.on_error}",
            mode=pol.runtime.mode,
        )
        _append_hook_log(effective_log, decision, "")
        return _format_hook_response(decision), (2 if decision.verdict == "deny" else 0)

    raw = raw_stdin.replace("\x00", "").strip()
    if not raw:
        decision = Decision(
            verdict="deny" if pol.runtime.on_error == "deny" else "allow",
            reason="Empty stdin payload.",
            policy_rule=f"runtime.on_error={pol.runtime.on_error}",
            mode=pol.runtime.mode,
        )
        _append_hook_log(effective_log, decision, "")
        return _format_hook_response(decision), (2 if decision.verdict == "deny" else 0)

    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("Hook payload must be a JSON object.")
    except (json.JSONDecodeError, ValueError) as exc:
        verdict = "deny" if pol.runtime.on_error == "deny" else "warn"
        decision = Decision(
            verdict=verdict,
            reason=f"Invalid hook JSON input: {redact_secrets(str(exc), max_chars=200)}",
            policy_rule=f"runtime.on_error={pol.runtime.on_error}",
            mode=pol.runtime.mode,
        )
        _append_hook_log(effective_log, decision, "")
        return _format_hook_response(decision), (2 if decision.verdict == "deny" else 0)

    harness = _detect_harness(payload)
    tool_name, tool_input, server_name = _extract_tool_payload(payload)
    decision = check_tool_call(tool_name, tool_input, server_name=server_name, policy=pol)
    _append_hook_log(effective_log, decision, tool_name, harness=harness)
    return _format_hook_response(decision, harness=harness), (2 if decision.verdict == "deny" else 0)


def _format_hook_response(decision: Decision, *, harness: str = "claude") -> dict[str, Any]:
    """Format a harness-compatible PreToolUse JSON decision."""
    perm = "deny" if decision.verdict == "deny" else "allow"
    safe_reason = redact_secrets(decision.reason, max_chars=300)

    # Cursor permission hooks require {permission: "allow"|"deny", user_message?, agent_message?}
    # and fail-closed on unexpected/malformed schemas.
    if harness == "cursor":
        out_cursor: dict[str, Any] = {"permission": perm}
        if decision.verdict == "deny":
            out_cursor["user_message"] = f"Blocked by RemMap: {safe_reason}"
            out_cursor["agent_message"] = f"Tool call blocked by RemMap runtime policy: {safe_reason}"
        elif decision.verdict == "warn":
            out_cursor["user_message"] = f"RemMap warning ({decision.mode}): {safe_reason}"
        return out_cursor

    # Claude Code & OpenAI Codex PreToolUse decision control schema.
    # Avoids unsupported Codex fields (continue: false, permissionDecision: "ask").
    out: dict[str, Any] = {
        "verdict": decision.verdict,
        "allowed": decision.allowed,
        "mode": decision.mode,
        "reason": safe_reason,
        "policy_rule": decision.policy_rule,
        "findings": [f.to_dict() for f in decision.findings],
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": perm,
            "permissionDecisionReason": safe_reason,
        },
    }
    if decision.verdict == "deny":
        out["decision"] = "block"
    elif decision.verdict == "warn":
        out["systemMessage"] = f"RemMap warning ({decision.mode}): {safe_reason}"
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
    try:
        raw = in_stream.read(_MAX_HOOK_STDIN_BYTES + 1)
    except UnicodeDecodeError:
        raw = ""
    resp, code = evaluate_pre_tool_use(
        raw,
        policy_path=policy_path,
        mode=mode,
        log_file=log_file,
    )
    out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
    out_stream.flush()
    return code
