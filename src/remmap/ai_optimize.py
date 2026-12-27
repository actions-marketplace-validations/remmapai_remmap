"""Opt-in local-model optimization proposals ('remmap optimize --ai').

Uses ONLY the user's own local Ollama / OpenAI-compatible localhost server by
default (zero cloud egress). Proposals are NEVER auto-applied and every proposal
is verified deterministically before being accepted.
"""

from __future__ import annotations

import json
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from remmap.scanners.mcp import scan_mcp
from remmap.scanners.optimize.prompt_eff import is_prompt_instruction_file
from remmap.scanners.skill import scan_skill
from remmap.tokens import estimate_tokens

LocalLlmCaller = Callable[[str, str, str], str]


@dataclass
class AiProposal:
    path: str
    kind: str
    original_tokens_est: int
    proposed_tokens_est: int
    verified: bool
    rejection_reason: str | None = None
    proposed_text: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "kind": self.kind,
            "original_tokens_est": self.original_tokens_est,
            "proposed_tokens_est": self.proposed_tokens_est,
            "estimated_tokens_saved": max(0, self.original_tokens_est - self.proposed_tokens_est),
            "token_estimate_method": "heuristic",
            "verified": self.verified,
            "rejection_reason": self.rejection_reason,
            "proposed_text": self.proposed_text if self.verified else "",
        }


@dataclass
class AiOptimizeReport:
    endpoint: str
    model: str
    proposals: list[AiProposal] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "model": self.model,
            "proposals_only": True,
            "proposals": [p.to_dict() for p in self.proposals],
            "errors": list(self.errors),
        }


def _is_localhost_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def _default_ollama_call(endpoint: str, model: str, prompt: str) -> str:
    url = endpoint.rstrip("/") + "/api/generate"
    body = json.dumps(
        {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.1},
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=45.0) as resp:
        data = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace"))
        return str(data.get("response") or "").strip()


def _verify_prompt_proposal(original: str, proposed: str) -> tuple[bool, str | None]:
    if not proposed.strip():
        return False, "Empty proposal returned by local model"
    orig_tok = estimate_tokens(original)
    prop_tok = estimate_tokens(proposed)
    if prop_tok >= orig_tok:
        return False, f"No estimated token reduction ({orig_tok} -> {prop_tok})"
    if prop_tok < max(10, int(orig_tok * 0.2)):
        return False, "Proposal over-compressed (>80% removed), risking loss of essential rules"

    for kw in ("never", "must not", "stop", "escalate", "fallback"):
        if re.search(rf"\b{re.escape(kw)}\b", original, re.IGNORECASE):
            if not re.search(rf"\b{re.escape(kw)}\b", proposed, re.IGNORECASE):
                return False, f"Proposal dropped safety/control keyword '{kw}'"

    with tempfile.TemporaryDirectory(prefix="remmap-ai-verify-") as td:
        orig_f = Path(td) / "orig_SKILL.md"
        prop_f = Path(td) / "prop_SKILL.md"
        orig_f.write_text(original, encoding="utf-8")
        prop_f.write_text(proposed, encoding="utf-8")
        orig_ids = {f.rule_id for f in scan_skill(orig_f).findings}
        prop_ids = {f.rule_id for f in scan_skill(prop_f).findings}
        new_ids = prop_ids - orig_ids
        if new_ids:
            return False, f"Proposal introduced security findings: {sorted(new_ids)}"

    return True, None


def _verify_mcp_proposal(original_json: str, proposed_json: str) -> tuple[bool, str | None]:
    try:
        orig_data = json.loads(original_json)
        prop_data = json.loads(proposed_json)
    except json.JSONDecodeError as exc:
        return False, f"Proposed JSON is invalid: {exc}"

    if not isinstance(orig_data, dict) or not isinstance(prop_data, dict):
        return False, "Proposed JSON root must remain an object"

    orig_tools = orig_data.get("tools", [])
    prop_tools = prop_data.get("tools", [])
    if isinstance(orig_tools, list):
        if not isinstance(prop_tools, list) or len(prop_tools) != len(orig_tools):
            return False, "Proposal altered tool count"
        orig_names = [t.get("name") for t in orig_tools if isinstance(t, dict)]
        prop_names = [t.get("name") for t in prop_tools if isinstance(t, dict)]
        if orig_names != prop_names:
            return False, "Proposal altered or reordered tool names"
        for ot, pt in zip(orig_tools, prop_tools):
            if not isinstance(ot, dict) or not isinstance(pt, dict):
                continue
            oschema = ot.get("inputSchema") or {}
            pschema = pt.get("inputSchema") or {}
            if isinstance(oschema, dict) and isinstance(pschema, dict):
                if set(oschema.get("required") or []) != set(pschema.get("required") or []):
                    return False, f"Proposal altered required parameters for tool '{ot.get('name')}'"

    orig_tok = estimate_tokens(original_json)
    prop_tok = estimate_tokens(proposed_json)
    if prop_tok >= orig_tok:
        return False, f"No estimated token reduction ({orig_tok} -> {prop_tok})"

    with tempfile.TemporaryDirectory(prefix="remmap-ai-mcp-") as td:
        orig_f = Path(td) / "orig_mcp.json"
        prop_f = Path(td) / "prop_mcp.json"
        orig_f.write_text(original_json, encoding="utf-8")
        prop_f.write_text(proposed_json, encoding="utf-8")
        orig_ids = {f.rule_id for f in scan_mcp(orig_f).findings}
        prop_ids = {f.rule_id for f in scan_mcp(prop_f).findings}
        new_ids = prop_ids - orig_ids
        if new_ids:
            return False, f"Proposal introduced MCP security findings: {sorted(new_ids)}"

    return True, None


def run_ai_optimize(
    target: str | Path,
    *,
    model: str = "qwen2.5-coder:7b",
    endpoint: str = "http://127.0.0.1:11434",
    allow_remote: bool = False,
    llm_caller: LocalLlmCaller | None = None,
    max_files: int = 5,
) -> AiOptimizeReport:
    """Generate deterministically verified local-LLM optimization proposals (never auto-applied)."""
    report = AiOptimizeReport(endpoint=endpoint, model=model)
    if not allow_remote and not _is_localhost_url(endpoint):
        report.errors.append(
            f"Refused non-localhost endpoint '{endpoint}'. Use a local runtime (127.0.0.1/localhost) or pass --allow-remote-ai explicitly."
        )
        return report

    root = Path(target)
    if not root.exists():
        report.errors.append(f"Target does not exist: {target}")
        return report

    caller = llm_caller or _default_ollama_call
    candidates = [root] if root.is_file() else sorted(root.rglob("*"))
    processed = 0

    for path in candidates:
        if processed >= max_files or not path.is_file():
            continue
        if any(p in (".git", ".venv", "node_modules", "__pycache__") for p in path.parts):
            continue

        is_prompt = is_prompt_instruction_file(path)
        is_mcp = path.suffix.lower() == ".json" and "mcp" in path.name.lower()
        if not (is_prompt or is_mcp):
            continue

        try:
            if path.stat().st_size > 200_000:
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue

        orig_tok = estimate_tokens(text)
        if orig_tok < 80:
            continue

        processed += 1
        rel = path.name if root.is_file() else path.relative_to(root).as_posix()
        if is_prompt:
            prompt = (
                "Tighten the following AI agent instruction file to use fewer tokens while preserving "
                "all safety rules, stop/fallback conditions, and technical requirements. Return ONLY the rewritten text:\n\n"
                + text
            )
        else:
            prompt = (
                "Tighten verbose tool descriptions in this MCP JSON manifest while keeping all tool names, "
                "inputSchema properties, types, and required fields identical. Return ONLY valid JSON:\n\n"
                + text
            )

        try:
            proposed = caller(endpoint, model, prompt)
        except (OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
            report.errors.append(f"Local model call failed for {rel}: {exc}")
            continue

        if is_prompt:
            ok, reason = _verify_prompt_proposal(text, proposed)
            kind = "prompt"
        else:
            ok, reason = _verify_mcp_proposal(text, proposed)
            kind = "mcp_description"

        report.proposals.append(
            AiProposal(
                path=rel,
                kind=kind,
                original_tokens_est=orig_tok,
                proposed_tokens_est=estimate_tokens(proposed),
                verified=ok,
                rejection_reason=reason,
                proposed_text=proposed if ok else "",
            )
        )

    return report
