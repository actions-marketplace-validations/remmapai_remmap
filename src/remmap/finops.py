"""LLM FinOps: prompt-cache analysis, context budgets, and deterministic MCP schema minification."""

from __future__ import annotations

import html as html_lib
import json
import re
from pathlib import Path
from typing import Any

from remmap.scanners.common import iter_files, rel_target, safe_read_text

_FILLER_PREFIXES = (
    r"^\s*this\s+tool\s+(?:allows\s+you\s+to|is\s+used\s+to|can\s+be\s+used\s+to|enables\s+you\s+to)\s+",
    r"^\s*use\s+this\s+tool\s+(?:to|when\s+you\s+(?:want|need)\s+to)\s+",
    r"^\s*a\s+tool\s+that\s+",
)

_CACHE_BUST_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Dynamic timestamp in prompt prefix", re.compile(r"(?:datetime\.(?:now|utcnow)|Date\.now\(\)|new\s+Date\(\)|\{\s*(?:now|timestamp|current_time|date)\s*\})", re.IGNORECASE)),
    ("Random UUID/nonce in prompt prefix", re.compile(r"(?:uuid\.uuid4\(\)|crypto\.randomUUID\(\)|Math\.random\(\)|\{\s*(?:request_id|session_id|nonce|uuid)\s*\})", re.IGNORECASE)),
    ("User input interpolated before static system prompt", re.compile(r"""(?:system_prompt|SYSTEM_PROMPT)\s*=\s*f["']\{\s*user_""", re.IGNORECASE)),
)

_PROMPT_NAMES = {"claude.md", "agents.md", "skill.md", ".cursorrules", ".windsurfrules", "copilot-instructions.md"}


def estimate_tokens(text: str) -> int:
    """Fast, deterministic heuristic token count (~4 chars/token)."""
    return max(1, (len(text) + 3) // 4) if text else 0


def _compact_description(desc: str, max_len: int = 180) -> str:
    s = re.sub(r"\s+", " ", desc).strip()
    for pat in _FILLER_PREFIXES:
        s = re.sub(pat, "", s, flags=re.IGNORECASE)
    if s and s[0].islower():
        s = s[0].upper() + s[1:]
    if len(s) > max_len:
        cut = s[:max_len].rsplit(" ", 1)[0].rstrip(" ,;:-")
        s = cut + "."
    return s


def _minify_schema_obj(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k in ("$comment", "examples"):
                continue
            if k == "description" and isinstance(v, str):
                out[k] = _compact_description(v, max_len=140)
            else:
                out[k] = _minify_schema_obj(v)
        return out
    if isinstance(obj, list):
        return [_minify_schema_obj(i) for i in obj]
    return obj


def minify_mcp_schema_json(text: str) -> tuple[str, dict[str, Any]]:
    """Deterministically compact MCP / tool JSON schemas while preserving all contract semantics."""
    data = json.loads(text)
    before_tokens = estimate_tokens(text)
    tools_compacted = 0

    def _compact_tool_list(items: list[Any]) -> list[Any]:
        nonlocal tools_compacted
        new_items: list[Any] = []
        for item in items:
            if not isinstance(item, dict):
                new_items.append(item)
                continue
            copy_item = dict(item)
            if isinstance(copy_item.get("description"), str):
                copy_item["description"] = _compact_description(copy_item["description"], max_len=180)
            for schema_key in ("inputSchema", "parameters"):
                if isinstance(copy_item.get(schema_key), dict):
                    copy_item[schema_key] = _minify_schema_obj(copy_item[schema_key])
            tools_compacted += 1
            new_items.append(copy_item)
        return new_items

    if isinstance(data, dict):
        out_data = dict(data)
        for list_key in ("tools", "skills", "functions"):
            if isinstance(out_data.get(list_key), list):
                out_data[list_key] = _compact_tool_list(out_data[list_key])
    elif isinstance(data, list):
        out_data = _compact_tool_list(data)
    else:
        return text, {"before_tokens": before_tokens, "after_tokens": before_tokens, "saved_tokens": 0, "savings_pct": 0.0, "tools_compacted": 0}

    compact_text = json.dumps(out_data, separators=(",", ":"), ensure_ascii=False) + "\n"
    after_tokens = estimate_tokens(compact_text)
    saved = max(0, before_tokens - after_tokens)
    pct = round((saved / before_tokens) * 100.0, 1) if before_tokens else 0.0
    return compact_text, {
        "before_tokens": before_tokens,
        "after_tokens": after_tokens,
        "saved_tokens": saved,
        "savings_pct": pct,
        "tools_compacted": tools_compacted,
    }


def analyze_finops(target: str | Path, turns_per_month: int = 10_000) -> dict[str, Any]:
    """Analyze prompt/skill/MCP context budgets, cache-busting risks, and monthly tier cost."""
    root = Path(target)
    prompt_files: list[dict[str, Any]] = []
    schema_files: list[dict[str, Any]] = []
    cache_risks: list[dict[str, Any]] = []
    total_reclaimable = 0

    for path in iter_files(root):
        text = safe_read_text(path)
        if text is None:
            continue
        rel = rel_target(path, root)
        lname = path.name.lower()

        if lname in _PROMPT_NAMES or (path.suffix.lower() == ".md" and "prompt" in lname):
            toks = estimate_tokens(text)
            prompt_files.append({"file": rel, "tokens": toks})

        if path.suffix.lower() == ".json" and ('"inputSchema"' in text or '"tools"' in text or '"parameters"' in text):
            try:
                _, stats = minify_mcp_schema_json(text)
                if stats["tools_compacted"] > 0:
                    schema_files.append({"file": rel, **stats})
                    total_reclaimable += stats["saved_tokens"]
            except Exception:
                pass

        if path.suffix.lower() in (".py", ".ts", ".tsx", ".js", ".mjs", ".md", ".txt"):
            head = text[:2500]
            if any(k in head.lower() for k in ("system_prompt", "system:", 'role": "system', "claude.md", "agents.md", "instructions")):
                for label, pat in _CACHE_BUST_PATTERNS:
                    m = pat.search(head)
                    if m:
                        line_no = head.count("\n", 0, m.start()) + 1
                        cache_risks.append({"file": rel, "line": line_no, "issue": label})

    prompt_tokens = sum(f["tokens"] for f in prompt_files)
    schema_tokens = sum(f["before_tokens"] for f in schema_files)
    always_loaded = prompt_tokens + schema_tokens
    monthly_input_tokens = always_loaded * turns_per_month
    millions = monthly_input_tokens / 1_000_000.0

    return {
        "target": str(target),
        "turns_per_month": turns_per_month,
        "always_loaded_tokens": always_loaded,
        "prompt_tokens": prompt_tokens,
        "schema_tokens": schema_tokens,
        "reclaimable_schema_tokens": total_reclaimable,
        "estimated_monthly_cost_usd": {
            "frontier_15_per_1m": round(millions * 15.0, 2),
            "mid_3_per_1m": round(millions * 3.0, 2),
            "small_025_per_1m": round(millions * 0.25, 2),
            "local_0_per_1m": 0.0,
        },
        "prompt_files": sorted(prompt_files, key=lambda x: -x["tokens"]),
        "schema_files": sorted(schema_files, key=lambda x: -x["saved_tokens"]),
        "cache_busting_risks": cache_risks,
    }


def format_finops(report: dict[str, Any], fmt: str = "text") -> str:
    if fmt == "json":
        return json.dumps(report, indent=2)
    costs = report["estimated_monthly_cost_usd"]
    c_front = costs["frontier_15_per_1m"]
    c_mid = costs["mid_3_per_1m"]
    c_small = costs["small_025_per_1m"]
    if fmt == "markdown":
        lines = [
            "# RemMap LLM FinOps Report",
            "- **Target:** " + str(report["target"]),
            f"- **Always-loaded context:** {report['always_loaded_tokens']:,} tokens (prompts: {report['prompt_tokens']:,}, schemas: {report['schema_tokens']:,})",
            f"- **Reclaimable MCP schema tokens:** {report['reclaimable_schema_tokens']:,} tokens (run: remmap fix --optimize-mcp)",
            f"- **Est. monthly cost ({report['turns_per_month']:,} turns):** Frontier USD {c_front} | Mid USD {c_mid} | Small USD {c_small} | Local USD 0",
            f"- **Prompt-cache busting risks:** {len(report['cache_busting_risks'])}",
        ]
        for r in report["cache_busting_risks"]:
            lines.append(f"  - {r['file']}:{r['line']} - {r['issue']}")
        return "\n".join(lines) + "\n"
    if fmt == "html":
        risks_html = "".join(
            f"<li><code>{html_lib.escape(r['file'])}:{r['line']}</code> - {html_lib.escape(r['issue'])}</li>"
            for r in report["cache_busting_risks"]
        ) or "<li>None detected.</li>"
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'><title>RemMap LLM FinOps Report</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#111}code{background:#f3f4f6;padding:2px 5px;border-radius:4px}</style>"
            "</head><body><h1>RemMap LLM FinOps Report</h1>"
            f"<p><strong>Always-loaded context:</strong> {report['always_loaded_tokens']:,} tokens "
            f"(Reclaimable via <code>remmap fix --optimize-mcp</code>: {report['reclaimable_schema_tokens']:,} tokens)</p>"
            f"<p><strong>Est. monthly input cost ({report['turns_per_month']:,} turns):</strong> "
            f"Frontier USD {c_front} | Mid USD {c_mid} | Small USD {c_small} | Local USD 0</p>"
            f"<h2>Prompt-Cache Busting Risks ({len(report['cache_busting_risks'])})</h2><ul>{risks_html}</ul></body></html>"
        )
    lines = [
        "RemMap LLM FinOps Report",
        f"  Target:                  {report['target']}",
        f"  Always-loaded context:   {report['always_loaded_tokens']:,} tokens (prompts {report['prompt_tokens']:,} + schemas {report['schema_tokens']:,})",
        f"  Reclaimable schema toks: {report['reclaimable_schema_tokens']:,} tokens (use: remmap fix --optimize-mcp)",
        f"  Est. monthly cost ({report['turns_per_month']:,} turns): Frontier USD {c_front} | Mid USD {c_mid} | Small USD {c_small} | Local USD 0",
        f"  Cache-busting risks:     {len(report['cache_busting_risks'])}",
    ]
    for r in report["cache_busting_risks"]:
        lines.append(f"    - {r['file']}:{r['line']} ({r['issue']})")
    return "\n".join(lines) + "\n"
