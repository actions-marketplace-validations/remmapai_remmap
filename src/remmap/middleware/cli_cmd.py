"""CLI helpers for remmap guard (init & test)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from remmap.middleware.core import ToolGuard
from remmap.middleware.policy import GuardPolicy
from remmap.middleware.sinks import decision_to_ocsf_events

_SNIPPETS: dict[str, str] = {
    "generic": (
        "from remmap.middleware import guard_tool\n\n"
        "@guard_tool(mode='{mode}', deny_tools=['shell_*'])\n"
        "def fetch_url(url: str) -> str:\n"
        "    return url\n"
    ),
    "mcp": (
        "from remmap.middleware import GuardPolicy, wrap_mcp_server\n\n"
        "mcp = wrap_mcp_server(mcp, policy=GuardPolicy(mode='{mode}', log_file='watch.jsonl'))\n"
    ),
    "langchain": (
        "from remmap.middleware import GuardPolicy, LangChainCallbackGuard, wrap_langchain_tool\n\n"
        "safe_tool = wrap_langchain_tool(my_tool, policy=GuardPolicy(mode='{mode}'))\n"
        "# Or attach as a callback: callbacks=[LangChainCallbackGuard(GuardPolicy(mode='{mode}'))]\n"
    ),
    "crewai": (
        "from remmap.middleware import CrewAIToolGuard, GuardPolicy\n\n"
        "guard = CrewAIToolGuard(GuardPolicy(mode='{mode}'))\n"
        "safe_tools = guard.wrap_tools([search_tool, fetch_tool])\n"
    ),
    "openai": (
        "from remmap.middleware import GuardPolicy, OpenAIAgentsGuard\n\n"
        "guard = OpenAIAgentsGuard(GuardPolicy(mode='{mode}'))\n"
        "result = guard.input_guardrail(tool_name='fetch', tool_arguments={{'url': 'https://example.com'}})\n"
    ),
    "claude": (
        "from remmap.middleware import ClaudeAgentGuard, GuardPolicy\n\n"
        "guard = ClaudeAgentGuard(GuardPolicy(mode='{mode}'))\n"
        "hooks = guard.hooks_dict()  # Pass directly to ClaudeAgentOptions(hooks=hooks)\n"
    ),
}


def render_guard_init(framework: str = 'generic', mode: str = 'audit') -> str:
    """Render a copy-pasteable starter integration snippet."""
    fw = (framework or 'generic').strip().lower()
    m = 'enforce' if (mode or '').strip().lower() == 'enforce' else 'audit'
    if fw == 'all':
        blocks = [f'# --- {k} ---\n' + v.format(mode=m) for k, v in _SNIPPETS.items()]
        return "\n".join(blocks)
    tpl = _SNIPPETS.get(fw, _SNIPPETS['generic'])
    return tpl.format(mode=m)


def run_guard_init(
    *,
    framework: str = "generic",
    mode: str = "audit",
    output: str | None = None,
) -> tuple[int, str]:
    snippet = render_guard_init(framework=framework, mode=mode)
    if output:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(snippet, encoding="utf-8")
        return 0, f"Wrote {framework} guardrail starter to {out_path}\n"
    return 0, snippet


def run_guard_test(
    *,
    tool_name: str,
    args_json: str | None = None,
    output_text: str | None = None,
    mode: str = "audit",
    policy_path: str | None = None,
    allow_tools: list[str] | None = None,
    deny_tools: list[str] | None = None,
    fmt: str = "text",
) -> tuple[int, str]:
    """Evaluate a simulated tool call or tool output against GuardPolicy."""
    if policy_path:
        pol = GuardPolicy.load(config_path=policy_path, mode=mode)
    else:
        pol = GuardPolicy(mode=mode)
    if allow_tools:
        pol.allow_tools = list(allow_tools)
    if deny_tools:
        pol.deny_tools = list(deny_tools)

    guard = ToolGuard(pol)
    parsed_args: Any = None
    if args_json:
        try:
            parsed_args = json.loads(args_json)
        except json.JSONDecodeError:
            parsed_args = args_json

    phase = "output" if output_text is not None else "input"
    if output_text is not None:
        dec = guard.evaluate_output(tool_name, output_text)
    else:
        dec = guard.evaluate_input(tool_name, parsed_args)

    exit_code = 1 if dec.verdict == "deny" else 0
    if fmt == "json":
        return exit_code, json.dumps(dec.to_dict(), indent=2) + '\n'
    if fmt == "ocsf":
        events = decision_to_ocsf_events(dec, tool_name=tool_name, phase=phase)
        return exit_code, "\n".join(json.dumps(e, separators=(",", ":")) for e in events) + "\n"

    lines = [
        f"RemMap Guard ({pol.mode} mode) -- {phase} check for tool '{tool_name}'",
        f"Verdict: {dec.verdict.upper()} | Findings: {len(dec.findings)} | Latency: {dec.latency_ms:.2f}ms",
        f"Reason: {dec.reason}",
    ]
    for f in dec.findings:
        lines.append(f"  - [{f.severity.value.upper()}] {f.rule_id}: {f.title} ({f.message})")
    return exit_code, "\n".join(lines) + "\n"
