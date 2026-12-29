"""Offline pure-stdlib stdio MCP security proxy ('remmap mcp-guard').

Wraps any MCP stdio server command, inspecting:
  1. Server launch command (allow/deny server policy, package pinning).
  2. tools/list responses (tool poisoning, hidden instructions, invisible Unicode).
  3. tools/call arguments (runtime policy, dangerous shell/path patterns, injection).
  4. tools/call results (indirect prompt injection in tool outputs).

Defaults to 'observe' mode (logs redacted warnings without blocking).
Set --mode enforce or [runtime] mode = "enforce" in .remmap.toml to block.
Makes zero network calls of its own.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, BinaryIO

from remmap.embed import (
    Decision,
    Policy,
    _check_unpinned_package,
    _match_patterns,
    check_mcp_tools,
    check_tool_call,
    check_tool_result,
    redact_secrets,
)


def _read_jsonrpc_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read one JSON-RPC message from a binary stream.

    Supports both newline-delimited JSON (MCP stdio default) and
    Content-Length header framing. Returns (message, framing)
    where framing is 'jsonl' or 'lsp', or (None, 'eof') on EOF.
    """
    while True:
        raw_line = stream.readline()
        if not raw_line:
            return None, "eof"
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                continue
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            if not body:
                return None, "eof"
            try:
                parsed = json.loads(body.decode("utf-8", errors="replace"))
                if isinstance(parsed, dict):
                    return parsed, "lsp"
            except json.JSONDecodeError:
                continue
        else:
            try:
                parsed = json.loads(stripped.decode("utf-8", errors="replace"))
                if isinstance(parsed, dict):
                    return parsed, "jsonl"
            except json.JSONDecodeError:
                continue


def _write_jsonrpc_message(stream: BinaryIO, message: dict[str, Any], framing: str, lock: threading.Lock) -> None:
    payload = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    with lock:
        if framing == "lsp":
            header = f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
            stream.write(header + payload)
        else:
            stream.write(payload + b"\n")
        stream.flush()


class _AuditLogger:
    """Thread-safe redacted JSONL logger for mcp-guard events."""

    def __init__(self, log_file: str | None = None, *, server_name: str = "") -> None:
        self._log_file = Path(log_file) if log_file else None
        self._server_name = server_name
        self._lock = threading.Lock()
        if self._log_file is not None:
            self._log_file.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: str, decision: Decision, *, extra: dict[str, Any] | None = None) -> None:
        record: dict[str, Any] = {
            "ts": round(time.time(), 3),
            "event": event,
            "server": self._server_name,
            "verdict": decision.verdict,
            "mode": decision.mode,
            "policy_rule": decision.policy_rule,
            "reason": redact_secrets(decision.reason, max_chars=300),
            "finding_count": len(decision.findings),
            "rule_ids": [f.rule_id for f in decision.findings],
            "latency_ms": round(decision.latency_ms, 3),
        }
        if extra:
            safe_extra = {k: redact_secrets(str(v), max_chars=200) for k, v in extra.items()}
            record["details"] = safe_extra

        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            if self._log_file is not None:
                try:
                    with self._log_file.open("a", encoding="utf-8") as fh:
                        fh.write(line + "\n")
                except OSError:
                    pass
            if decision.verdict in ("warn", "deny"):
                sys.stderr.write(f"[remmap mcp-guard] {line}\n")
                sys.stderr.flush()


def _check_launch_policy(command: list[str], *, server_name: str, policy: Policy) -> Decision | None:
    """Validate MCP server launch command against runtime policy before spawning."""
    rt = policy.runtime
    if server_name:
        if rt.deny_mcp_servers and _match_patterns([server_name], rt.deny_mcp_servers):
            verdict = "deny" if rt.mode == "enforce" else "warn"
            return Decision(
                verdict=verdict,
                reason=f"MCP server {server_name!r} is denied by [runtime].deny_mcp_servers.",
                policy_rule="runtime.deny_mcp_servers",
                mode=rt.mode,
            )
        if rt.allow_mcp_servers and not _match_patterns([server_name], rt.allow_mcp_servers):
            verdict = "deny" if rt.mode == "enforce" else "warn"
            return Decision(
                verdict=verdict,
                reason=f"MCP server {server_name!r} is not in [runtime].allow_mcp_servers.",
                policy_rule="runtime.allow_mcp_servers",
                mode=rt.mode,
            )
    if rt.pin_mcp_packages and command:
        findings = _check_unpinned_package(command[0], command[1:])
        if findings:
            verdict = "deny" if rt.mode == "enforce" else "warn"
            return Decision(
                verdict=verdict,
                findings=findings,
                reason=findings[0].message,
                policy_rule="runtime.pin_mcp_packages",
                mode=rt.mode,
            )
    return None


def _extract_result_text(result: Any) -> str:
    """Extract text content from an MCP tools/call result object."""
    if not isinstance(result, dict):
        return str(result or "")
    content = result.get("content")
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict):
                if isinstance(item.get("text"), str):
                    parts.append(item["text"])
                elif isinstance(item.get("data"), str):
                    parts.append(item["data"])
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(parts)
    return json.dumps(result, ensure_ascii=False)


def run_mcp_guard(
    command: list[str],
    *,
    policy_path: str | None = None,
    mode: str | None = None,
    server_name: str | None = None,
    log_file: str | None = None,
    client_in: BinaryIO | None = None,
    client_out: BinaryIO | None = None,
) -> int:
    """Run the stdio MCP guard proxy wrapping command.

    Returns the wrapped server's exit code (or non-zero if launch is blocked).
    """
    if not command:
        sys.stderr.write("remmap mcp-guard: missing server command after '--'.\n")
        return 2

    pol = Policy.load(".", config_path=policy_path) if policy_path else Policy.load(".")
    if mode:
        pol.runtime.mode = mode.strip().lower()
        pol.runtime.__post_init__()
    effective_log = log_file or pol.runtime.log_file
    sname = server_name or Path(command[0]).name
    logger = _AuditLogger(effective_log, server_name=sname)

    launch_decision = _check_launch_policy(command, server_name=sname, policy=pol)
    if launch_decision is not None:
        logger.log("server_launch", launch_decision, extra={"command": " ".join(command)})
        if launch_decision.verdict == "deny":
            return 2

    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
    )
    assert proc.stdin is not None and proc.stdout is not None

    cin = client_in or sys.stdin.buffer
    cout = client_out or sys.stdout.buffer
    cout_lock = threading.Lock()
    srv_in_lock = threading.Lock()
    pending_lock = threading.Lock()
    pending: dict[Any, tuple[str, str, str]] = {}

    def _client_to_server() -> None:
        try:
            while True:
                msg, framing = _read_jsonrpc_message(cin)
                if msg is None:
                    break
                method = str(msg.get("method") or "")
                req_id = msg.get("id")

                if method == "tools/call":
                    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
                    tname = str(params.get("name") or "")
                    targs = params.get("arguments")
                    decision = check_tool_call(tname, targs, server_name=sname, policy=pol)
                    logger.log("tools/call", decision, extra={"tool": tname})
                    if decision.verdict == "deny":
                        if req_id is not None:
                            err_resp = {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {
                                    "code": -32001,
                                    "message": f"Blocked by RemMap runtime policy: {redact_secrets(decision.reason, max_chars=240)}",
                                    "data": {
                                        "verdict": decision.verdict,
                                        "policy_rule": decision.policy_rule,
                                        "rule_ids": [f.rule_id for f in decision.findings],
                                    },
                                },
                            }
                            _write_jsonrpc_message(cout, err_resp, framing, cout_lock)
                        continue
                    if req_id is not None:
                        with pending_lock:
                            pending[req_id] = ("tools/call", tname, framing)
                elif req_id is not None and method:
                    with pending_lock:
                        pending[req_id] = (method, "", framing)

                try:
                    _write_jsonrpc_message(proc.stdin, msg, framing, srv_in_lock)
                except (BrokenPipeError, OSError):
                    break
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    def _server_to_client() -> None:
        while True:
            msg, framing = _read_jsonrpc_message(proc.stdout)
            if msg is None:
                break
            req_id = msg.get("id")
            req_meta: tuple[str, str, str] | None = None
            if req_id is not None:
                with pending_lock:
                    req_meta = pending.pop(req_id, None)

            out_framing = req_meta[2] if req_meta is not None else framing

            if req_meta is not None and "result" in msg:
                method, tname, _ = req_meta
                if method == "tools/list":
                    result = msg.get("result")
                    tools = result.get("tools") if isinstance(result, dict) else None
                    if isinstance(tools, list):
                        decision = check_mcp_tools(tools, server_name=sname, policy=pol)
                        logger.log("tools/list", decision, extra={"tool_count": len(tools)})
                        if decision.verdict == "deny":
                            flagged = set(decision.metadata.get("flagged_tools") or [])
                            safe_tools = [t for t in tools if not (isinstance(t, dict) and str(t.get("name") or "") in flagged)]
                            msg = dict(msg)
                            new_res = dict(result)
                            new_res["tools"] = safe_tools
                            msg["result"] = new_res
                elif method == "tools/call":
                    text = _extract_result_text(msg.get("result"))
                    decision = check_tool_result(tname, text, server_name=sname, policy=pol)
                    logger.log("tools/result", decision, extra={"tool": tname})
                    if decision.verdict == "deny":
                        msg = {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32002,
                                "message": f"Tool output blocked by RemMap runtime policy: {redact_secrets(decision.reason, max_chars=240)}",
                                "data": {
                                    "verdict": decision.verdict,
                                    "policy_rule": decision.policy_rule,
                                    "rule_ids": [f.rule_id for f in decision.findings],
                                },
                            },
                        }

            try:
                _write_jsonrpc_message(cout, msg, out_framing, cout_lock)
            except (BrokenPipeError, OSError):
                break

    t_c2s = threading.Thread(target=_client_to_server, name="remmap-mcp-guard-c2s", daemon=True)
    t_s2c = threading.Thread(target=_server_to_client, name="remmap-mcp-guard-s2c", daemon=True)
    t_c2s.start()
    t_s2c.start()

    t_c2s.join()
    t_s2c.join(timeout=5.0)
    try:
        return proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            return proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            return proc.wait()
