"""Thin LangChain tool middleware example using remmap.embed.

Requires no hard dependency in remmap itself. Works with any callable tool or
LangChain BaseTool / wrap_tool_call middleware hook.
"""

from __future__ import annotations

from typing import Any, Callable

from remmap.embed import Decision, Policy, check_tool_call, check_tool_result


class RemMapToolBlockedError(PermissionError):
    """Raised in enforce mode when RemMap denies a tool call or tool output."""

    def __init__(self, decision: Decision) -> None:
        super().__init__(decision.reason)
        self.decision = decision


class RemMapToolGuard:
    """Wrap any LangChain-style tool handler with RemMap observe/enforce checks."""

    def __init__(self, policy: Policy | None = None) -> None:
        self.policy = policy or Policy.load(".")
        self.last_input_decision: Decision | None = None
        self.last_output_decision: Decision | None = None

    def wrap_tool_call(
        self,
        tool_name: str,
        tool_args: dict[str, Any] | str | None,
        handler: Callable[[Any], Any],
    ) -> Any:
        in_decision = check_tool_call(tool_name, tool_args, policy=self.policy)
        self.last_input_decision = in_decision
        if in_decision.verdict == "deny":
            raise RemMapToolBlockedError(in_decision)

        result = handler(tool_args)

        out_decision = check_tool_result(tool_name, result, policy=self.policy)
        self.last_output_decision = out_decision
        if out_decision.verdict == "deny":
            raise RemMapToolBlockedError(out_decision)
        return result
