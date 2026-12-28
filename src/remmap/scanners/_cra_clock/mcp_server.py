"""Stdio JSON-RPC 2.0 MCP server exposing cra_triage, cra_clock, and cra_draft."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .clock import compute_clock
from .draft import build_draft
from .triage import triage

PROTOCOL_VERSION = "2024-11-05"

_KIND = {"type": "string", "enum": ["vulnerability", "incident"], "description": "vulnerability (Art. 14(1)) or incident (Art. 14(3))."}
_TRI = {"type": "string", "enum": ["yes", "no", "unknown"]}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "cra_triage",
        "description": "Deterministic EU CRA Article 14 reportability triage for actively exploited vulnerabilities and severe incidents. Offline unless check_feeds is true. Informational technical helper; not legal advice.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": _KIND,
                "actively_exploited": _TRI,
                "reliable_evidence": _TRI,
                "severe_impact": _TRI,
                "affects_protection": {**_TRI, "description": "Art. 14(5)(a) criterion."},
                "malicious_code": {**_TRI, "description": "Art. 14(5)(b) criterion."},
                "cve": {"type": "string"},
                "check_feeds": {"type": "boolean", "default": False, "description": "Check remmap.com/threats.json and CISA KEV over HTTPS (SSRF-safe allowlist)."},
            },
            "required": ["kind"],
        },
    },
    {
        "name": "cra_clock",
        "description": "Compute CRA Article 14 UTC deadlines: 24-hour early warning, 72-hour notification, and final report (14 days after a fix is available for vulnerabilities; one month after the 72-hour notification for incidents). Informational technical helper; not legal advice.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": _KIND,
                "aware_at": {"type": "string", "description": "ISO 8601 awareness timestamp."},
                "fix_available_at": {"type": "string"},
                "notified_72h_at": {"type": "string"},
                "now": {"type": "string", "description": "Optional ISO 8601 reference time."},
                "warn_within_hours": {"type": "number"},
            },
            "required": ["kind", "aware_at"],
        },
    },
    {
        "name": "cra_draft",
        "description": "Generate a structured notification draft aligned to CRA Art. 14(2)/(4) fields for a human to review and paste into ENISA's Single Reporting Platform. Informational technical helper; not legal advice.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": _KIND,
                "stage": {"type": "string", "enum": ["early-warning", "notification", "final", "all"]},
                "product": {"type": "string"},
                "product_version": {"type": "string"},
                "aware_at": {"type": "string"},
                "summary": {"type": "string"},
                "member_states": {"type": "string"},
                "mitigation_status": {"type": "string"},
                "user_measures": {"type": "string"},
                "cve": {"type": "string", "description": "Comma-separated CVE IDs."},
                "advisory": {"type": "string"},
                "severity": {"type": "string"},
                "fix_available_at": {"type": "string"},
                "notified_72h_at": {"type": "string"},
            },
            "required": ["kind"],
        },
    },
]


def _result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _call(name: str, a: dict[str, Any]) -> dict[str, Any]:
    if name == "cra_triage":
        return triage(
            a.get("kind", ""),
            actively_exploited=a.get("actively_exploited"),
            reliable_evidence=a.get("reliable_evidence"),
            severe_impact=a.get("severe_impact"),
            affects_protection=a.get("affects_protection"),
            malicious_code=a.get("malicious_code"),
            cve=a.get("cve"),
            check_feeds_live=bool(a.get("check_feeds", False)),
        )
    if name == "cra_clock":
        if "aware_at" not in a:
            raise KeyError("aware_at")
        warn = a.get("warn_within_hours")
        return compute_clock(
            a.get("kind", ""),
            str(a["aware_at"]),
            fix_available_at=a.get("fix_available_at"),
            notified_72h_at=a.get("notified_72h_at"),
            now=a.get("now"),
            warn_within_hours=float(warn) if warn is not None else None,
        )
    if name == "cra_draft":
        allowed = {
            "stage", "product", "product_version", "aware_at", "summary", "member_states",
            "mitigation_status", "user_measures", "cve", "advisory", "severity",
            "threat_actor", "root_cause", "malicious_suspected", "sensitivity",
            "fix_available_at", "notified_72h_at",
        }
        kwargs = {k: v for k, v in a.items() if k in allowed and v is not None}
        return build_draft(a.get("kind", ""), **kwargs)
    raise LookupError(name)


def handle_request(msg: Any) -> dict[str, Any] | None:
    if not isinstance(msg, dict):
        return _error(None, -32600, "Invalid Request")
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if method == "initialize":
        return _result(req_id, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "remmap-cra-clock", "version": __version__},
        })
    if isinstance(method, str) and method.startswith("notifications/"):
        return None
    if method == "ping":
        return _result(req_id, {})
    if method == "tools/list":
        return _result(req_id, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            payload = _call(str(name), args if isinstance(args, dict) else {})
        except KeyError as exc:
            return _error(req_id, -32602, f"Missing required argument: {exc.args[0]}")
        except LookupError:
            return _error(req_id, -32601, f"Unknown tool: {name}")
        except (ValueError, TypeError) as exc:
            return _result(req_id, {"content": [{"type": "text", "text": json.dumps({"error": str(exc)})}], "isError": True})
        return _result(req_id, {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}], "isError": False})
    if req_id is None:
        return None
    return _error(req_id, -32601, f"Method not found: {method}")


def serve_stdio(in_stream: TextIO | None = None, out_stream: TextIO | None = None) -> int:
    stdin = in_stream or sys.stdin
    stdout = out_stream or sys.stdout
    for raw in stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = _error(None, -32700, f"Parse error: {exc}")
        else:
            resp = handle_request(msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0
