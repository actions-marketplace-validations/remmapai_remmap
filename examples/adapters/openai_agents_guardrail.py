"""Thin OpenAI Agents SDK tool guardrail example using remmap.embed.

Requires no hard dependency in remmap itself. Copy into your project or import
when openai-agents is installed.
"""

from __future__ import annotations

import json
from typing import Any

from remmap.embed import Decision, Policy, check_tool_call, check_tool_result


def evaluate_openai_tool_input(
    tool_name: str,
    tool_arguments: str | dict[str, Any] | None,
    *,
    policy: Policy | None = None,
) -> dict[str, Any]:
    """Check an OpenAI Agents SDK tool input before execution.

    Returns a plain dict matching ToolGuardrailFunctionOutput semantics:
    {"tripwire_triggered": bool, "decision": Decision.to_dict()}.
    """
    parsed_args: Any = tool_arguments
    if isinstance(tool_arguments, str):
        try:
            parsed_args = json.loads(tool_arguments)
        except json.JSONDecodeError:
            parsed_args = tool_arguments
    decision: Decision = check_tool_call(tool_name, parsed_args, policy=policy)
    return {
        "tripwire_triggered": decision.verdict == "deny",
        "verdict": decision.verdict,
        "reason": decision.reason,
        "decision": decision.to_dict(),
    }


def evaluate_openai_tool_output(
    tool_name: str,
    output: Any,
    *,
    policy: Policy | None = None,
) -> dict[str, Any]:
    """Check an OpenAI Agents SDK tool output after execution."""
    decision: Decision = check_tool_result(tool_name, output, policy=policy)
    return {
        "tripwire_triggered": decision.verdict == "deny",
        "verdict": decision.verdict,
        "reason": decision.reason,
        "decision": decision.to_dict(),
    }
