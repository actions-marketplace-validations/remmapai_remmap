"""OpenAI-compatible LLM provider client and configuration for RemMap BYOM.

Zero-dependency stdlib HTTP client supporting Ollama, LM Studio, llama.cpp,
vLLM, OpenAI, and any custom OpenAI-compatible /v1/chat/completions endpoint.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, TextIO

PROVIDER_PRESETS: dict[str, dict[str, str]] = {
    "ollama": {
        "base_url": "http://127.0.0.1:11434/v1",
        "api_key_env": "",
        "description": "Local Ollama OpenAI-compatible endpoint",
    },
    "lmstudio": {
        "base_url": "http://127.0.0.1:1234/v1",
        "api_key_env": "",
        "description": "Local LM Studio OpenAI-compatible server",
    },
    "llamacpp": {
        "base_url": "http://127.0.0.1:8080/v1",
        "api_key_env": "",
        "description": "Local llama.cpp llama-server OpenAI-compatible endpoint",
    },
    "vllm": {
        "base_url": "http://127.0.0.1:8000/v1",
        "api_key_env": "VLLM_API_KEY",
        "description": "vLLM OpenAI-compatible serving endpoint",
    },
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "api_key_env": "OPENAI_API_KEY",
        "description": "OpenAI-compatible remote API endpoint",
    },
}

VALID_LLM_MODES = ("triage", "explain", "expand")
_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")


class LLMProviderError(RuntimeError):
    """Raised when an LLM endpoint request fails or returns an invalid payload."""


def validate_env_var_name(name: str) -> str:
    """Validate that api_key_env is an environment variable name, never a raw secret."""
    cleaned = str(name or "").strip()
    if not cleaned:
        return ""
    if not _ENV_VAR_RE.match(cleaned):
        raise ValueError(
            "api_key_env must be an environment variable name (e.g. OPENAI_API_KEY), "
            "never a literal API key or secret."
        )
    return cleaned


def is_local_or_private_url(url: str) -> bool:
    """Return True if the URL targets localhost, a loopback, private, link-local, or Tailscale IP."""
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    if host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return (
            ip.is_loopback
            or ip.is_private
            or ip.is_link_local
            or (isinstance(ip, ipaddress.IPv4Address) and ip in _TAILSCALE_CGNAT)
        )
    except ValueError:
        return False


def _scrub_secret(text: str, secret: str) -> str:
    if secret and len(secret) >= 4:
        return text.replace(secret, "[REDACTED]")
    return text


@dataclass
class LLMConfig:
    """Configuration for the opt-in Bring-Your-Own-Model (BYOM) module."""

    provider: str = ""
    base_url: str = ""
    model: str = ""
    api_key_env: str = ""
    timeout: float = 60.0
    temperature: float = 0.0
    max_tokens: int = 1536
    max_findings: int = 50
    max_snippet_lines: int = 40
    expand_max_rounds: int = 3
    expand_max_files: int = 8
    expand_max_chars: int = 24000
    extra_headers: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.provider = str(self.provider or "").strip().lower()
        self.base_url = str(self.base_url or "").strip()
        self.model = str(self.model or "").strip()
        self.api_key_env = validate_env_var_name(self.api_key_env)

        if self.provider and self.provider in PROVIDER_PRESETS:
            preset = PROVIDER_PRESETS[self.provider]
            if not self.base_url:
                self.base_url = preset["base_url"]
            if not self.api_key_env and preset["api_key_env"]:
                self.api_key_env = preset["api_key_env"]
        elif self.provider and self.provider != "custom":
            valid = ", ".join(sorted((*PROVIDER_PRESETS, "custom")))
            raise ValueError(f"Unknown LLM provider preset {self.provider!r}; expected one of: {valid}.")

        if self.base_url:
            parsed = urllib.parse.urlparse(self.base_url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError(f"Invalid LLM base_url {self.base_url!r}; must be an http(s) URL.")
            self.base_url = self.base_url.rstrip("/")

        self.timeout = max(1.0, float(self.timeout))
        self.temperature = max(0.0, min(2.0, float(self.temperature)))
        self.max_tokens = max(64, int(self.max_tokens))
        self.max_findings = max(1, int(self.max_findings))
        self.max_snippet_lines = max(6, int(self.max_snippet_lines))
        self.expand_max_rounds = max(1, min(10, int(self.expand_max_rounds)))
        self.expand_max_files = max(1, min(50, int(self.expand_max_files)))
        self.expand_max_chars = max(2000, int(self.expand_max_chars))

    @property
    def is_configured(self) -> bool:
        return bool(self.base_url and self.model)

    @property
    def chat_completions_url(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        if self.base_url.endswith("/v1"):
            return f"{self.base_url}/chat/completions"
        return f"{self.base_url}/v1/chat/completions"

    def resolve_api_key(self) -> str:
        """Read the API key from the configured environment variable name at call time."""
        if not self.api_key_env:
            return ""
        return os.environ.get(self.api_key_env, "").strip()

    def to_dict(self) -> dict[str, Any]:
        """Safe dictionary representation (never includes any secret value)."""
        return {
            "provider": self.provider or "custom",
            "base_url": self.base_url,
            "model": self.model,
            "api_key_env": self.api_key_env,
            "is_local_or_private": is_local_or_private_url(self.base_url) if self.base_url else False,
            "timeout": self.timeout,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "max_findings": self.max_findings,
            "max_snippet_lines": self.max_snippet_lines,
            "expand_max_rounds": self.expand_max_rounds,
            "expand_max_files": self.expand_max_files,
            "expand_max_chars": self.expand_max_chars,
        }


def parse_llm_section(raw: dict[str, Any]) -> LLMConfig:
    """Parse the [llm] section of .remmap.toml."""
    if not isinstance(raw, dict):
        raise ValueError("[llm] section in .remmap.toml must be a table.")
    if "api_key" in raw or "api-key" in raw or "token" in raw:
        raise ValueError(
            "Do not put literal API keys in .remmap.toml [llm]; "
            "set api_key_env to the environment variable name instead."
        )

    def _get(*keys: str, default: Any = None) -> Any:
        for k in keys:
            if k in raw and raw[k] is not None:
                return raw[k]
        return default

    return LLMConfig(
        provider=str(_get("provider", default="") or ""),
        base_url=str(_get("base_url", "base-url", "url", default="") or ""),
        model=str(_get("model", default="") or ""),
        api_key_env=str(_get("api_key_env", "api-key-env", default="") or ""),
        timeout=float(_get("timeout", default=60.0)),
        temperature=float(_get("temperature", default=0.0)),
        max_tokens=int(_get("max_tokens", "max-tokens", default=1536)),
        max_findings=int(_get("max_findings", "max-findings", default=50)),
        max_snippet_lines=int(_get("max_snippet_lines", "max-snippet-lines", default=40)),
        expand_max_rounds=int(_get("expand_max_rounds", "expand-max-rounds", default=3)),
        expand_max_files=int(_get("expand_max_files", "expand-max-files", default=8)),
        expand_max_chars=int(_get("expand_max_chars", "expand-max-chars", default=24000)),
    )


def warn_if_remote(config: LLMConfig, *, stream: TextIO | None = None) -> bool:
    """Emit a clear privacy notice if the configured endpoint is not local/private.

    Returns True if a remote-endpoint warning was emitted.
    """
    if not config.base_url or is_local_or_private_url(config.base_url):
        return False
    parsed = urllib.parse.urlparse(config.base_url)
    host = parsed.hostname or config.base_url
    out = stream if stream is not None else sys.stderr
    out.write(
        f"RemMap LLM notice: endpoint {host!r} is not localhost or a private network address. "
        "Bounded code snippets from scanned files will leave this machine.\n"
    )
    return True


HttpPostFn = Callable[[str, dict[str, str], bytes, float], tuple[int, str]]


def _default_http_post(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    ctx = ssl.create_default_context() if url.startswith("https://") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read(2 * 1024 * 1024)
            return int(resp.status), raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read(65536).decode("utf-8", errors="replace")
        except Exception:
            pass
        return int(exc.code), err_body
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        raise LLMProviderError(f"LLM endpoint connection error: {exc}") from exc


class OpenAICompatibleClient:
    """Minimal OpenAI-compatible /v1/chat/completions client."""

    def __init__(
        self,
        config: LLMConfig,
        *,
        http_post: HttpPostFn | None = None,
    ) -> None:
        if not config.base_url:
            raise ValueError("LLM base_url is required (set --llm-url, --llm-provider, or [llm] in .remmap.toml).")
        if not config.model:
            raise ValueError("LLM model is required (set --llm-model or [llm].model in .remmap.toml).")
        self.config = config
        self._http_post = http_post or _default_http_post

    def chat(
        self,
        messages: list[dict[str, str]],
        *,
        json_mode: bool = True,
        max_tokens: int | None = None,
        temperature: float | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Send a chat completion request and return (content, usage_dict)."""
        api_key = self.config.resolve_api_key()
        if self.config.api_key_env and not api_key and not is_local_or_private_url(self.config.base_url):
            raise LLMProviderError(
                f"Environment variable {self.config.api_key_env!r} is not set for remote endpoint."
            )

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "remmap-llm/1.0",
        }
        for k, v in self.config.extra_headers.items():
            headers[str(k)] = str(v)
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "temperature": self.config.temperature if temperature is None else temperature,
            "max_tokens": self.config.max_tokens if max_tokens is None else max_tokens,
            "stream": False,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}

        body = json.dumps(payload).encode("utf-8")
        url = self.config.chat_completions_url

        try:
            status, text = self._http_post(url, headers, body, self.config.timeout)
        except LLMProviderError as exc:
            raise LLMProviderError(_scrub_secret(str(exc), api_key)) from None

        if status in (400, 422) and json_mode and "response_format" in text.lower():
            payload.pop("response_format", None)
            body = json.dumps(payload).encode("utf-8")
            try:
                status, text = self._http_post(url, headers, body, self.config.timeout)
            except LLMProviderError as exc:
                raise LLMProviderError(_scrub_secret(str(exc), api_key)) from None

        if status < 200 or status >= 300:
            snippet = _scrub_secret(text[:300].strip(), api_key)
            raise LLMProviderError(f"LLM endpoint returned HTTP {status}: {snippet}")

        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise LLMProviderError(
                f"LLM endpoint returned non-JSON response: {_scrub_secret(str(exc), api_key)}"
            ) from None

        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise LLMProviderError("LLM response missing 'choices' list.")
        first = choices[0] if isinstance(choices[0], dict) else {}
        msg = first.get("message") if isinstance(first.get("message"), dict) else {}
        content = msg.get("content")
        if not isinstance(content, str):
            content = ""
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        return content, usage
