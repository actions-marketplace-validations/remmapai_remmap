"""Opt-in Bring-Your-Own-Model (BYOM) module for RemMap.

Provides advisory triage, plain-language explanation + patch suggestions, and
read-only repo-confined expand mode against any OpenAI-compatible endpoint.
Off by default; nothing is sent anywhere unless explicitly configured.
"""

from remmap.llm.engine import (
    apply_unified_diff,
    extract_code_snippet,
    parse_llm_modes,
    run_llm_assist,
)
from remmap.llm.provider import (
    LLMConfig,
    LLMProviderError,
    OpenAICompatibleClient,
    PROVIDER_PRESETS,
    VALID_LLM_MODES,
    is_local_or_private_url,
    parse_llm_section,
    validate_env_var_name,
    warn_if_remote,
)
from remmap.llm.safety import FencedData, extract_json_object, sanitize_and_fence
from remmap.llm.tools import (
    ALLOWED_EXPAND_TOOLS,
    ExpandToolbox,
    PathConfinementError,
    resolve_confined_path,
)

__all__ = [
    "ALLOWED_EXPAND_TOOLS",
    "ExpandToolbox",
    "FencedData",
    "LLMConfig",
    "LLMProviderError",
    "OpenAICompatibleClient",
    "PROVIDER_PRESETS",
    "PathConfinementError",
    "VALID_LLM_MODES",
    "apply_unified_diff",
    "extract_code_snippet",
    "extract_json_object",
    "is_local_or_private_url",
    "parse_llm_modes",
    "parse_llm_section",
    "resolve_confined_path",
    "run_llm_assist",
    "sanitize_and_fence",
    "validate_env_var_name",
    "warn_if_remote",
]
