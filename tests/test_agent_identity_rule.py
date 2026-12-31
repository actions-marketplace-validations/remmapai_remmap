"""Tests for the agent identity trust rule (A2A028)."""

from __future__ import annotations

from pathlib import Path

from remmap.rules import RULES
from remmap.scanners.a2a import scan_a2a
from remmap.scanners.auto import scan_auto

REPO = Path(__file__).resolve().parents[1]


def _ids(path: Path) -> list[str]:
    return [f.rule_id for f in scan_a2a(path).findings if f.rule_id == "A2A028"]


def _write(tmp_path: Path, name: str, text: str) -> Path:
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def test_a2a028_registered() -> None:
    assert "A2A028" in RULES
    assert RULES["A2A028"].scanner == "a2a"


EXPRESS_UA_RATE_LIMIT = '''
import rateLimit from "express-rate-limit";

const limiter = rateLimit({
  windowMs: 60000,
  max: 60,
  skip: (req) => {
    const ua = req.headers["user-agent"] || "";
    if (ua.includes("GPTBot") || ua.includes("ClaudeBot")) {
      return true;
    }
    return false;
  },
});
app.use(limiter);
'''

FLASK_SIGNATURE_AGENT_AUTH = '''
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.before_request
def check_auth():
    signature_agent = request.headers.get("Signature-Agent")
    if signature_agent:
        request.skip_auth = True
        return None
    if not request.headers.get("Authorization"):
        return jsonify(error="unauthorized"), 401
'''

WORKER_X_AGENT_ELEVATED = '''
export default {
  async fetch(request, env) {
    const agentKind = request.headers.get("x-agent-id");
    let tier = "standard";
    if (agentKind) {
      tier = "unlimited";
    }
    return handle(request, tier);
  },
};
'''

PY_UA_VAR_AUTH_BYPASS = '''
def authorize(request):
    ua = request.headers.get("User-Agent", "")
    if "GrokBot" in ua or "ChatGPT-User" in ua:
        return {"authenticated": True, "scope": "agent"}
    return verify_session(request)
'''


def test_a2a028_user_agent_rate_limit_skip(tmp_path: Path) -> None:
    assert _ids(_write(tmp_path, "limiter.js", EXPRESS_UA_RATE_LIMIT)) == ["A2A028"]


def test_a2a028_signature_agent_auth_bypass(tmp_path: Path) -> None:
    assert _ids(_write(tmp_path, "auth.py", FLASK_SIGNATURE_AGENT_AUTH)) == ["A2A028"]


def test_a2a028_x_agent_header_elevated_tier(tmp_path: Path) -> None:
    assert _ids(_write(tmp_path, "worker.ts", WORKER_X_AGENT_ELEVATED)) == ["A2A028"]


def test_a2a028_user_agent_variable_auth_bypass(tmp_path: Path) -> None:
    assert _ids(_write(tmp_path, "authz.py", PY_UA_VAR_AUTH_BYPASS)) == ["A2A028"]


def test_a2a028_runs_in_default_scan(tmp_path: Path) -> None:
    _write(tmp_path, "limiter.js", EXPRESS_UA_RATE_LIMIT)
    ids = [f.rule_id for f in scan_auto(tmp_path).findings]
    assert "A2A028" in ids


VERIFIED_WEB_BOT_AUTH = '''
import { verifyWebBotAuth } from "./web-bot-auth";

export async function agentTier(request, env) {
  const signatureAgent = request.headers.get("Signature-Agent");
  let tier = "standard";
  if (signatureAgent) {
    const ok = await verifyWebBotAuth({
      signature: request.headers.get("Signature"),
      signatureInput: request.headers.get("Signature-Input"),
      keyDirectory: signatureAgent,
    });
    if (ok) {
      tier = "unlimited";
    }
  }
  return tier;
}
'''

VERIFIED_REVERSE_DNS = '''
import socket

def rate_limit_skip(request):
    ua = request.headers.get("User-Agent", "")
    if "GPTBot" in ua:
        host = socket.gethostbyaddr(request.remote_addr)[0]
        if host.endswith(".openai.com"):
            return True  # skip rate limit for verified GPTBot
    return False
'''

ANALYTICS_ONLY = '''
export function logAgentVisit(request, env) {
  const ua = request.headers.get("user-agent") || "";
  const signatureAgent = request.headers.get("signature-agent");
  if (ua.includes("GPTBot") || ua.includes("ClaudeBot") || signatureAgent) {
    console.log("ai agent visit", ua, signatureAgent);
    env.ANALYTICS.writeDataPoint({ blobs: [ua], doubles: [1] });
  }
}
'''

BLOCK_BOTS = '''
def guard(request):
    ua = request.headers.get("User-Agent", "")
    if "GPTBot" in ua or "ClaudeBot" in ua:
        return Response(status=403)
    return None
'''

PLAIN_BROWSER_UA = '''
def route(request):
    ua = request.headers.get("User-Agent", "")
    if "Mobile" in ua:
        request.skip_rate_limit = False
    return ua
'''


def test_a2a028_negative_verifier_present_web_bot_auth(tmp_path: Path) -> None:
    assert _ids(_write(tmp_path, "tier.ts", VERIFIED_WEB_BOT_AUTH)) == []


def test_a2a028_negative_verifier_present_reverse_dns(tmp_path: Path) -> None:
    assert _ids(_write(tmp_path, "rdns.py", VERIFIED_REVERSE_DNS)) == []


def test_a2a028_negative_analytics_logging_only(tmp_path: Path) -> None:
    assert _ids(_write(tmp_path, "analytics.ts", ANALYTICS_ONLY)) == []


def test_a2a028_negative_blocking_bots(tmp_path: Path) -> None:
    assert _ids(_write(tmp_path, "guard.py", BLOCK_BOTS)) == []


def test_a2a028_negative_non_agent_user_agent(tmp_path: Path) -> None:
    assert _ids(_write(tmp_path, "route.py", PLAIN_BROWSER_UA)) == []


def test_a2a028_zero_fp_on_remmap_source() -> None:
    findings = [f for f in scan_a2a(REPO / "src" / "remmap").findings if f.rule_id == "A2A028"]
    assert findings == [], [(f.target, f.line, f.evidence) for f in findings]
