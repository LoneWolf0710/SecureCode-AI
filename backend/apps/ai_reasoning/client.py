"""Provider-agnostic LLM client for the AI reasoning pass (guide §5).

Supports both:
- Cloud providers: Anthropic Claude, OpenAI, or any OpenAI-compatible HTTPS API
  (NVIDIA NIM, OpenRouter, etc.)
- Offline local models: Ollama (`http://127.0.0.1:11434/v1`), LM Studio
  (`http://127.0.0.1:1234/v1`), or any local OpenAI-compatible server (`llama-server`).

Runtime desktop settings (`ai_config.load_runtime_settings()`) overlay Django
settings when present so users can switch between offline & online models in
the UI without restarting.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import requests
from django.conf import settings

from .ai_config import (
    DEFAULT_LMSTUDIO_BASE,
    DEFAULT_OLLAMA_BASE,
    load_runtime_settings,
    normalize_openai_base,
)

ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION = "2023-06-01"
# Default endpoint; `AI_OPENAI_BASE_URL` overrides it for OpenAI-compatible
# gateways (OpenRouter, NVIDIA NIM, local Ollama/LM Studio).
OPENAI_URL = "https://api.openai.com/v1/chat/completions"


def _openai_url(base_override: str | None = None) -> str:
    base = (
        base_override
        if base_override is not None
        else (getattr(settings, "AI_OPENAI_BASE_URL", "") or "")
    ).rstrip("/")
    return f"{base}/chat/completions" if base else OPENAI_URL


class LLMError(RuntimeError):
    """Raised when no provider is configured or the provider call fails."""


@dataclass(frozen=True)
class ProviderConfig:
    provider: str  # anthropic | openai | ollama | lmstudio | local
    model: str
    api_key: str
    base_url: str = ""
    json_mode: bool | None = None
    max_tokens: int | None = None
    timeout_seconds: int | None = None


def resolve_provider(override: dict[str, Any] | None = None) -> ProviderConfig | None:
    """Resolve the active AI provider, or None for static-only execution."""
    rt = load_runtime_settings()
    if override:
        rt = {**rt, **override}

    anthropic_key = rt.get("anthropic_api_key") or getattr(settings, "ANTHROPIC_API_KEY", "") or ""
    openai_key = rt.get("openai_api_key") or getattr(settings, "OPENAI_API_KEY", "") or ""
    choice = str(rt.get("mode") or getattr(settings, "AI_PROVIDER", "auto") or "auto").strip().lower()

    json_mode = (
        bool(rt["json_mode"])
        if "json_mode" in rt
        else bool(getattr(settings, "AI_OPENAI_JSON_MODE", True))
    )
    max_tokens = int(rt.get("max_tokens") or getattr(settings, "AI_MAX_TOKENS", 4096))
    timeout_seconds = int(rt.get("timeout_seconds") or getattr(settings, "AI_TIMEOUT_SECONDS", 120))

    if choice in {"disabled", "none", "static_only"}:
        return None

    if choice == "ollama":
        model = (rt.get("ollama_model") or getattr(settings, "AI_MODEL_OPENAI", "") or "qwen2.5-coder:7b").strip()
        if not model:
            return None
        base = normalize_openai_base(rt.get("ollama_base_url") or DEFAULT_OLLAMA_BASE)
        return ProviderConfig(
            provider="ollama",
            model=model,
            api_key="ollama",
            base_url=base,
            json_mode=json_mode,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
        )

    if choice == "lmstudio":
        model = (rt.get("lmstudio_model") or "local-model").strip()
        base = normalize_openai_base(rt.get("lmstudio_base_url") or DEFAULT_LMSTUDIO_BASE)
        return ProviderConfig(
            provider="lmstudio",
            model=model,
            api_key="lm-studio",
            base_url=base,
            json_mode=json_mode,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
        )

    if choice == "local":
        base = normalize_openai_base(rt.get("local_base_url") or getattr(settings, "AI_OPENAI_BASE_URL", ""))
        model = (rt.get("local_model") or getattr(settings, "AI_MODEL_OPENAI", "") or "local-model").strip()
        if not base:
            return None
        return ProviderConfig(
            provider="local",
            model=model,
            api_key=rt.get("local_api_key") or openai_key or "local",
            base_url=base,
            json_mode=json_mode,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
        )

    if choice == "anthropic":
        candidates = ["anthropic"]
    elif choice == "openai":
        candidates = ["openai"]
    else:  # auto
        candidates = ["anthropic", "openai"]

    for provider in candidates:
        if provider == "anthropic" and anthropic_key:
            return ProviderConfig(
                provider="anthropic",
                model=rt.get("anthropic_model") or settings.AI_MODEL_ANTHROPIC,
                api_key=anthropic_key,
                base_url=ANTHROPIC_URL,
                json_mode=json_mode,
                max_tokens=max_tokens,
                timeout_seconds=timeout_seconds,
            )
        if provider == "openai" and openai_key:
            return ProviderConfig(
                provider="openai",
                model=rt.get("openai_model") or settings.AI_MODEL_OPENAI,
                api_key=openai_key,
                base_url=rt.get("openai_base_url") or getattr(settings, "AI_OPENAI_BASE_URL", ""),
                json_mode=json_mode,
                max_tokens=max_tokens,
                timeout_seconds=timeout_seconds,
            )
    return None


def llm_available() -> bool:
    return resolve_provider() is not None


def complete(
    system_prompt: str,
    user_prompt: str,
    override_config: dict[str, Any] | None = None,
) -> str:
    """Single-turn completion. Raises LLMError on any provider failure."""
    config = resolve_provider(override=override_config)
    if config is None:
        raise LLMError(
            "no LLM provider configured: set ANTHROPIC_API_KEY or OPENAI_API_KEY, or choose Ollama/LM Studio in AI Settings"
        )
    try:
        if config.provider == "anthropic":
            return _call_anthropic(config, system_prompt, user_prompt)
        return _call_openai(config, system_prompt, user_prompt)
    except requests.RequestException as exc:
        raise LLMError(f"{config.provider} request failed: {exc}") from exc
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        raise LLMError(
            f"{config.provider} returned an unexpected payload: {exc}"
        ) from exc


def _call_anthropic(
    config: ProviderConfig, system_prompt: str, user_prompt: str
) -> str:
    response = requests.post(
        ANTHROPIC_URL,
        headers={
            "x-api-key": config.api_key,
            "anthropic-version": ANTHROPIC_VERSION,
            "content-type": "application/json",
        },
        json={
            "model": config.model,
            "max_tokens": config.max_tokens or settings.AI_MAX_TOKENS,
            "temperature": 0,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        },
        timeout=config.timeout_seconds or settings.AI_TIMEOUT_SECONDS,
    )
    if response.status_code >= 400:
        raise LLMError(
            f"anthropic HTTP {response.status_code}: {response.text[:300]}"
        )
    payload = response.json()
    return "".join(
        block.get("text", "")
        for block in payload.get("content", [])
        if block.get("type") == "text"
    )


def _call_openai(
    config: ProviderConfig, system_prompt: str, user_prompt: str
) -> str:
    use_json_mode = (
        config.json_mode
        if config.json_mode is not None
        else getattr(settings, "AI_OPENAI_JSON_MODE", True)
    )
    url = _openai_url(config.base_url or None)
    timeout = config.timeout_seconds or settings.AI_TIMEOUT_SECONDS
    max_tokens = config.max_tokens or settings.AI_MAX_TOKENS

    def _post(with_json_mode: bool) -> requests.Response:
        body: dict[str, Any] = {
            "model": config.model,
            "max_tokens": max_tokens,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if with_json_mode:
            body["response_format"] = {"type": "json_object"}
        headers = {"Content-Type": "application/json"}
        if config.api_key:
            headers["Authorization"] = f"Bearer {config.api_key}"
        return requests.post(url, headers=headers, json=body, timeout=timeout)

    response = _post(use_json_mode)
    # Local Ollama/LM Studio models or OpenAI-compatible relays sometimes reject
    # `response_format: json_object`; fall back cleanly to prompt-enforced JSON.
    if (
        use_json_mode
        and response.status_code in {400, 422}
        and any(tok in response.text.lower() for tok in ("response_format", "json_object", "json_schema"))
    ):
        response = _post(False)

    if response.status_code >= 400:
        raise LLMError(f"{config.provider} HTTP {response.status_code}: {response.text[:300]}")
    payload = response.json()
    content = payload["choices"][0]["message"]["content"] or ""
    if use_json_mode and content.strip() in {"", "{}", "[]"}:
        fallback_resp = _post(False)
        if fallback_resp.status_code < 400:
            content = fallback_resp.json()["choices"][0]["message"]["content"] or content
    return content
