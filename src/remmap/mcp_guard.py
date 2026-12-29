"""Offline pure-stdlib stdio MCP security proxy ('remmap mcp-guard').

Wraps any MCP stdio server command, inspecting:
  1. Server launch command (allow/deny server policy, package pinning, inline shell/env risks).
  2. tools/list responses (tool poisoning, hidden instructions, invisible Unicode, homoglyphs).
  3. tools/call arguments (runtime policy, dangerous shell/path/exfil/secret/metadata patterns).
  4. tools/call results (indirect prompt injection in tool outputs).

Defaults to 'observe' mode (logs redacted warnings without blocking, never drops/corrupts messages).
Set --mode enforce or [runtime] mode = "enforce" in .remmap.toml to block.
Makes zero network calls of its own.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from remmap._runtime_hardening import check_launch_command_risks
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

DEFAULT_MAX_MESSAGE_BYTES = 16 * 1024 * 1024  # 16 MiB DoS cap
_MAX_PENDING_REQUESTS = 4096
_MAX_HEADER_LINES = 32


@dataclass(frozen=True)
class _FramedPacket:
    """One framed JSON-RPC packet read from a binary stream."""

    framing: str  # 'jsonl' | 'lsp' | 'eof'
    raw_bytes: bytes = b""
    parsed: dict[str, Any] | list[Any] | None = None
    error: str | None = None


def _read_exact(stream: BinaryIO, length: int) -> bytes:
    """Read exactly length bytes from stream (looping over partial pipe reads) or until EOF."""
    if length <= 0:
        return b""
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _readline_bounded(stream: BinaryIO, max_bytes: int) -> tuple[bytes, bool]:
    """Read one line up to max_bytes. Returns (data, exceeded_limit)."""
    # BinaryIO.readline(limit) reads at most limit bytes on Python 3.10+.
    line = stream.readline(max_bytes + 1)
    if len(line) > max_bytes and not line.endswith(b"\n"):
        # Drain the rest of the oversized line safely without retaining it in memory.
        while True:
            discard = stream.readline(65536)
            if not discard or discard.endswith(b"\n"):
                break
        return line[:256], True
    return line, False


def _read_jsonrpc_packet(
    stream: BinaryIO,
    *,
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
) -> _FramedPacket:
    """Read one framed JSON-RPC message (object or batch array) from a binary stream.

    Supports newline-delimited JSON ('jsonl') and Content-Length header framing ('lsp')
    including multi-header LSP blocks (e.g., Content-Type before Content-Length).
    Never OOMs on huge Content-Length or huge lines, and returns raw_bytes on parse errors
    so observe mode can pass bytes through without dropping or corrupting traffic.
    """
    while True:
        raw_line, exceeded = _readline_bounded(stream, max_message_bytes)
        if not raw_line:
            return _FramedPacket(framing="eof")
        if exceeded:
            return _FramedPacket(
                framing="jsonl",
                raw_bytes=b"",
                parsed=None,
                error=f"JSONL message exceeded max_message_bytes ({max_message_bytes}).",
            )
        stripped = raw_line.strip()
        if not stripped:
            continue

        # Detect LSP/Content-Length header block (Content-Length or Content-Type first)
        low = stripped.lower()
        if low.startswith((b"content-length:", b"content-type:")):
            headers: dict[bytes, bytes] = {}
            raw_headers = [raw_line]
            k, _, v = stripped.partition(b":")
            headers[k.strip().lower()] = v.strip()

            header_count = 1
            while header_count < _MAX_HEADER_LINES:
                hdr, hdr_exceeded = _readline_bounded(stream, 8192)
                if not hdr:
                    return _FramedPacket(framing="eof")
                raw_headers.append(hdr)
                if hdr_exceeded:
                    return _FramedPacket(framing="lsp", error="LSP header line exceeded 8192 bytes.")
                if hdr in (b"\r\n", b"\n"):
                    break
                if b":" in hdr:
                    hk, _, hv = hdr.strip().partition(b":")
                    headers[hk.strip().lower()] = hv.strip()
                header_count += 1

            cl_raw = headers.get(b"content-length")
            if cl_raw is None:
                return _FramedPacket(
                    framing="lsp",
                    raw_bytes=b"".join(raw_headers),
                    error="Missing Content-Length header in LSP frame.",
                )
            try:
                length = int(cl_raw)
            except ValueError:
                return _FramedPacket(
                    framing="lsp",
                    raw_bytes=b"".join(raw_headers),
                    error="Invalid non-integer Content-Length header.",
                )
            if length < 0 or length > max_message_bytes:
                return _FramedPacket(
                    framing="lsp",
                    raw_bytes=b"",
                    error=f"Content-Length {length} out of allowed bounds [0, {max_message_bytes}].",
                )
            body = _read_exact(stream, length)
            if len(body) < length:
                return _FramedPacket(framing="eof")
            try:
                decoded = body.decode("utf-8")
            except UnicodeDecodeError as exc:
                return _FramedPacket(
                    framing="lsp",
                    raw_bytes=body,
                    error=f"Invalid UTF-8 in LSP frame: {exc}",
                )
            try:
                parsed = json.loads(decoded)
            except json.JSONDecodeError as exc:
                return _FramedPacket(
                    framing="lsp",
                    raw_bytes=body,
                    error=f"Malformed JSON in LSP frame: {exc}",
                )
            if isinstance(parsed, (dict, list)):
                return _FramedPacket(framing="lsp", raw_bytes=body, parsed=parsed)
            return _FramedPacket(
                framing="lsp",
                raw_bytes=body,
                error="JSON-RPC payload must be an object or batch array.",
            )

        # Otherwise treat as newline-delimited JSON
        try:
            decoded = stripped.decode("utf-8")
        except UnicodeDecodeError as exc:
            return _FramedPacket(
                framing="jsonl",
                raw_bytes=raw_line,
                error=f"Invalid UTF-8 in JSONL frame: {exc}",
            )
        try:
            parsed = json.loads(decoded)
        except json.JSONDecodeError as exc:
            return _FramedPacket(
                framing="jsonl",
                raw_bytes=raw_line,
                error=f"Malformed JSON in JSONL frame: {exc}",
            )
        if isinstance(parsed, (dict, list)):
            return _FramedPacket(framing="jsonl", raw_bytes=raw_line, parsed=parsed)
        return _FramedPacket(
            framing="jsonl",
            raw_bytes=raw_line,
            error="JSON-RPC payload must be an object or batch array.",
        )


def _read_jsonrpc_message(stream: BinaryIO) -> tuple[dict[str, Any] | list[Any] | None, str]:
    """Backward-compatible wrapper returning (parsed_message, framing)."""
    while True:
        pkt = _read_jsonrpc_packet(stream)
        if pkt.framing == "eof":
            return None, "eof"
        if pkt.parsed is not None:
            return pkt.parsed, pkt.framing


def _write_jsonrpc_message(
    stream: BinaryIO,
    message: dict[str, Any] | list[Any],
    framing: str,
    lock: threading.Lock,
) -> None:
    payload = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    with lock:
        if framing == "lsp":
            header = f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
            stream.write(header + payload)
        else:
            stream.write(payload + b"\n")
        stream.flush()


def _write_raw_packet(
    stream: BinaryIO,
    raw_bytes: bytes,
    framing: str,
    lock: threading.Lock,
) -> None:
    if not raw_bytes:
        return
    with lock:
        if framing == "lsp":
            header = f"Content-Length: {len(raw_bytes)}\r\n\r\n".encode("ascii")
            stream.write(header + raw_bytes)
        else:
            data = raw_bytes if raw_bytes.endswith(b"\n") else raw_bytes + b"\n"
            stream.write(data)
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
            "server": redact_secrets(self._server_name, max_chars=120),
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
                try:
                    sys.stderr.write(f"[remmap mcp-guard] {line}\n")
                    sys.stderr.flush()
                except OSError:
                    pass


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
    if command:
        risk_findings = [
            f for f in check_launch_command_risks(command[0], command[1:])
            if f.rule_id.upper() not in policy.ignore_rules
        ]
        if risk_findings:
            verdict = "deny" if rt.mode == "enforce" else "warn"
            return Decision(
                verdict=verdict,
                findings=risk_findings,
                reason=redact_secrets(risk_findings[0].message, max_chars=240),
                policy_rule=f"rule:{risk_findings[0].rule_id}",
                mode=rt.mode,
            )
        if rt.pin_mcp_packages:
            findings = [
                f for f in _check_unpinned_package(command[0], command[1:])
                if f.rule_id.upper() not in policy.ignore_rules
            ]
            if findings:
                verdict = "deny" if rt.mode == "enforce" else "warn"
                return Decision(
                    verdict=verdict,
                    findings=findings,
                    reason=redact_secrets(findings[0].message, max_chars=240),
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
                res_obj = item.get("resource")
                if isinstance(res_obj, dict) and isinstance(res_obj.get("text"), str):
                    parts.append(res_obj["text"])
            elif isinstance(item, str):
                parts.append(item)
        if parts:
            return "\n".join(parts)
    return json.dumps(result, ensure_ascii=False)


def _record_pending(
    pending: OrderedDict[Any, tuple[str, str, str]],
    lock: threading.Lock,
    req_id: Any,
    meta: tuple[str, str, str],
) -> None:
    if req_id is None or isinstance(req_id, (dict, list)):
        return
    with lock:
        pending[req_id] = meta
        pending.move_to_end(req_id)
        while len(pending) > _MAX_PENDING_REQUESTS:
            pending.popitem(last=False)


def run_mcp_guard(
    command: list[str],
    *,
    policy_path: str | None = None,
    mode: str | None = None,
    server_name: str | None = None,
    log_file: str | None = None,
    client_in: BinaryIO | None = None,
    client_out: BinaryIO | None = None,
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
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

    try:
        proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
        )
    except OSError as exc:
        err_dec = Decision(
            verdict="deny",
            reason=f"Failed to launch MCP server: {redact_secrets(str(exc), max_chars=200)}",
            policy_rule="runtime.launch_error",
            mode=pol.runtime.mode,
        )
        logger.log("server_launch", err_dec)
        return 2

    assert proc.stdin is not None and proc.stdout is not None

    cin = client_in or sys.stdin.buffer
    cout = client_out or sys.stdout.buffer
    cout_lock = threading.Lock()
    srv_in_lock = threading.Lock()
    pending_lock = threading.Lock()
    pending: OrderedDict[Any, tuple[str, str, str]] = OrderedDict()

    def _inspect_client_msg(msg: Any, framing: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Inspect one client JSON-RPC object. Returns (forward_msg, immediate_error_resp)."""
        if not isinstance(msg, dict):
            return msg, None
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
                    return None, err_resp
                # JSON-RPC 2.0: notifications have no id and MUST NOT receive a response.
                return None, None
            if req_id is not None:
                _record_pending(pending, pending_lock, req_id, ("tools/call", tname, framing))
        elif req_id is not None and method:
            _record_pending(pending, pending_lock, req_id, (method, "", framing))

        return msg, None

    def _inspect_server_msg(msg: Any, default_framing: str) -> tuple[Any, str]:
        """Inspect one server JSON-RPC response object. Returns (out_msg, out_framing)."""
        if not isinstance(msg, dict):
            return msg, default_framing
        req_id = msg.get("id")
        req_meta: tuple[str, str, str] | None = None
        if req_id is not None and not isinstance(req_id, (dict, list)):
            with pending_lock:
                req_meta = pending.pop(req_id, None)

        out_framing = req_meta[2] if req_meta else default_framing
        if req_meta and "result" in msg:
            method, tname, _ = req_meta
            if method == "tools/list":
                result = msg.get("result")
                if isinstance(result, dict) and isinstance(result.get("tools"), list):
                    tools_list = result["tools"]
                    decision = check_mcp_tools(tools_list, server_name=sname, policy=pol)
                    logger.log("tools/list", decision, extra={"tool_count": len(tools_list)})
                    if decision.verdict == "deny":
                        flagged = set(decision.metadata.get("flagged_tools") or [])
                        safe_tools = [
                            t for t in tools_list
                            if not (isinstance(t, dict) and str(t.get("name") or "") in flagged)
                        ]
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
        return msg, out_framing

    def _client_to_server() -> None:
        try:
            while True:
                pkt = _read_jsonrpc_packet(cin, max_message_bytes=max_message_bytes)
                if pkt.framing == "eof":
                    break
                if pkt.error is not None or pkt.parsed is None:
                    deny_err = pol.runtime.mode == "enforce" and pol.runtime.on_error == "deny"
                    err_dec = Decision(
                        verdict="deny" if deny_err else "warn",
                        reason=pkt.error or "Malformed JSON-RPC packet from client.",
                        policy_rule=f"runtime.on_error={pol.runtime.on_error}",
                        mode=pol.runtime.mode,
                    )
                    logger.log("protocol_error", err_dec, extra={"direction": "client_to_server"})
                    if deny_err:
                        try:
                            _write_jsonrpc_message(
                                cout,
                                {
                                    "jsonrpc": "2.0",
                                    "id": None,
                                    "error": {"code": -32700, "message": "Malformed or oversized JSON-RPC message blocked by RemMap."},
                                },
                                pkt.framing,
                                cout_lock,
                            )
                        except (BrokenPipeError, OSError, ValueError):
                            break
                        continue
                    # Observe mode / on_error=warn: never drop valid/raw bytes unless oversized (raw_bytes empty).
                    if pkt.raw_bytes:
                        try:
                            _write_raw_packet(proc.stdin, pkt.raw_bytes, pkt.framing, srv_in_lock)
                        except (BrokenPipeError, OSError, ValueError):
                            break
                    continue

                if isinstance(pkt.parsed, list):
                    to_forward: list[Any] = []
                    immediate_errors: list[dict[str, Any]] = []
                    for item in pkt.parsed:
                        fwd, err_resp = _inspect_client_msg(item, pkt.framing)
                        if fwd is not None:
                            to_forward.append(fwd)
                        if err_resp is not None:
                            immediate_errors.append(err_resp)
                    if immediate_errors:
                        try:
                            _write_jsonrpc_message(cout, immediate_errors, pkt.framing, cout_lock)
                        except (BrokenPipeError, OSError, ValueError):
                            break
                    if to_forward:
                        try:
                            _write_jsonrpc_message(proc.stdin, to_forward, pkt.framing, srv_in_lock)
                        except (BrokenPipeError, OSError, ValueError):
                            break
                else:
                    fwd, err_resp = _inspect_client_msg(pkt.parsed, pkt.framing)
                    if err_resp is not None:
                        try:
                            _write_jsonrpc_message(cout, err_resp, pkt.framing, cout_lock)
                        except (BrokenPipeError, OSError, ValueError):
                            break
                    if fwd is not None:
                        try:
                            _write_jsonrpc_message(proc.stdin, fwd, pkt.framing, srv_in_lock)
                        except (BrokenPipeError, OSError, ValueError):
                            break
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    def _server_to_client() -> None:
        try:
            while True:
                pkt = _read_jsonrpc_packet(proc.stdout, max_message_bytes=max_message_bytes)
                if pkt.framing == "eof":
                    break
                if pkt.error is not None or pkt.parsed is None:
                    deny_err = pol.runtime.mode == "enforce" and pol.runtime.on_error == "deny"
                    err_dec = Decision(
                        verdict="deny" if deny_err else "warn",
                        reason=pkt.error or "Malformed JSON-RPC packet from server.",
                        policy_rule=f"runtime.on_error={pol.runtime.on_error}",
                        mode=pol.runtime.mode,
                    )
                    logger.log("protocol_error", err_dec, extra={"direction": "server_to_client"})
                    if deny_err:
                        continue
                    if pkt.raw_bytes:
                        try:
                            _write_raw_packet(cout, pkt.raw_bytes, pkt.framing, cout_lock)
                        except (BrokenPipeError, OSError, ValueError):
                            break
                    continue

                if isinstance(pkt.parsed, list):
                    out_batch: list[Any] = []
                    out_framing = pkt.framing
                    for item in pkt.parsed:
                        out_item, item_framing = _inspect_server_msg(item, pkt.framing)
                        out_framing = item_framing
                        out_batch.append(out_item)
                    try:
                        _write_jsonrpc_message(cout, out_batch, out_framing, cout_lock)
                    except (BrokenPipeError, OSError, ValueError):
                        break
                else:
                    out_msg, out_framing = _inspect_server_msg(pkt.parsed, pkt.framing)
                    try:
                        _write_jsonrpc_message(cout, out_msg, out_framing, cout_lock)
                    except (BrokenPipeError, OSError, ValueError):
                        break
        finally:
            try:
                proc.stdout.close()
            except OSError:
                pass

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
