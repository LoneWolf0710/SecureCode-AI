"""Runtime AI provider settings store & local model discovery (Ollama / LM Studio).

Persists user-selected AI settings (offline local models or online API keys) in
`settings.AI_SETTINGS_FILE` (typically `%LOCALAPPDATA%/SecureCodeAI/ai_settings.json`
in desktop mode) so switching between Ollama, LM Studio, OpenAI, NVIDIA NIM, and
Anthropic takes effect immediately without editing `.env` or restarting.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

import requests
from django.conf import settings

DEFAULT_OLLAMA_BASE = "http://127.0.0.1:11434"
DEFAULT_LMSTUDIO_BASE = "http://127.0.0.1:1234"
DEFAULT_OPENAI_BASE = "https://api.openai.com/v1"

VALID_MODES = {
    "auto",
    "ollama",
    "lmstudio",
    "local",
    "openai",
    "anthropic",
    "disabled",
}

RECOMMENDED_OFFLINE_MODELS = [
    {"id": "qwen2.5-coder:7b", "label": "Qwen 2.5 Coder 7B (Recommended)", "vram": "~5 GB"},
    {"id": "qwen2.5-coder:14b", "label": "Qwen 2.5 Coder 14B (High Accuracy)", "vram": "~9 GB"},
    {"id": "llama3.1:8b", "label": "Llama 3.1 8B (General)", "vram": "~5 GB"},
    {"id": "deepseek-coder-v2:16b", "label": "DeepSeek Coder V2 16B", "vram": "~10 GB"},
    {"id": "codellama:7b", "label": "CodeLlama 7B", "vram": "~4.5 GB"},
    {"id": "mistral:7b", "label": "Mistral 7B", "vram": "~4.5 GB"},
]

CLOUD_PROVIDER_PRESETS = {
    "openrouter": {
        "label": "OpenRouter",
        "base_url": "https://openrouter.ai/api/v1",
        "models": [
            "nvidia/nemotron-3.5-super-vl:free",
            "qwen/qwen3-coder:free",
            "deepseek/deepseek-chat-v3-0324:free",
            "meta-llama/llama-3.3-70b-instruct:free",
            "anthropic/claude-3.5-sonnet",
            "openai/gpt-4o",
        ],
    },
    "openai": {
        "label": "OpenAI",
        "base_url": "https://api.openai.com/v1",
        "models": [
            "gpt-4o",
            "gpt-4o-mini",
            "gpt-4.1",
            "gpt-4.1-mini",
            "o3-mini",
        ],
    },
    "nvidia": {
        "label": "NVIDIA NIM",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "models": [
            "nvidia/nemotron-3.5-bolt-e4b",
            "nvidia/nemotron-3.5-lightning-30b-a3b",
            "nvidia/nemotron-3.5-super-vl-120b-a12b",
            "mistralai/mistral-large-4-1t-a52b",
        ],
    },
    "groq": {
        "label": "Groq",
        "base_url": "https://api.groq.com/openai/v1",
        "models": [
            "llama-3.3-70b-versatile",
            "qwen-2.5-coder-32b",
            "deepseek-r1-distill-llama-70b",
        ],
    },
}

ANTHROPIC_PRESET_MODELS = [
    "claude-sonnet-4-20250514",
    "claude-3-7-sonnet-latest",
    "claude-3-5-sonnet-latest",
    "claude-3-5-haiku-latest",
]


def _settings_path() -> Path | None:
    raw = getattr(settings, "AI_SETTINGS_FILE", "") or ""
    raw = str(raw).strip()
    return Path(raw) if raw else None


def load_runtime_settings() -> dict[str, Any]:
    """Load persisted desktop/runtime AI settings, returning {} if none exist."""
    path = _settings_path()
    if path is None or not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_runtime_settings(updates: dict[str, Any]) -> dict[str, Any]:
    """Merge and atomically persist runtime AI settings."""
    path = _settings_path()
    if path is None:
        # Even in test environments without AI_SETTINGS_FILE, allow explicit path override
        raise RuntimeError("AI_SETTINGS_FILE is not configured.")

    current = load_runtime_settings()
    merged = {**current}

    if "mode" in updates:
        mode = str(updates["mode"] or "auto").strip().lower()
        if mode not in VALID_MODES:
            raise ValueError(f"Unsupported AI mode: {mode}")
        merged["mode"] = mode

    for str_key in (
        "ollama_base_url",
        "ollama_model",
        "lmstudio_base_url",
        "lmstudio_model",
        "local_base_url",
        "local_model",
        "openai_base_url",
        "openai_model",
        "anthropic_model",
    ):
        if str_key in updates and updates[str_key] is not None:
            merged[str_key] = str(updates[str_key]).strip()

    # Handle secret keys carefully: empty string clears ONLY when explicitly flagged,
    # while masked/sentinel placeholders preserve the existing saved key.
    for key_field, clear_flag in (
        ("openai_api_key", "clear_openai_api_key"),
        ("anthropic_api_key", "clear_anthropic_api_key"),
        ("local_api_key", "clear_local_api_key"),
    ):
        if updates.get(clear_flag):
            merged[key_field] = ""
        elif key_field in updates:
            val = str(updates[key_field] or "").strip()
            if val and not val.startswith("••••"):
                merged[key_field] = val

    if "json_mode" in updates and updates["json_mode"] is not None:
        merged["json_mode"] = bool(updates["json_mode"])

    if "max_tokens" in updates and updates["max_tokens"] is not None:
        max_tokens = int(updates["max_tokens"])
        merged["max_tokens"] = max(512, min(32768, max_tokens))

    if "timeout_seconds" in updates and updates["timeout_seconds"] is not None:
        timeout = int(updates["timeout_seconds"])
        merged["timeout_seconds"] = max(15, min(600, timeout))

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".ai_settings_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(merged, fh, indent=2)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.remove(tmp_name)
            except OSError:
                pass
    return merged


def _mask_key(key: str) -> str:
    if not key:
        return ""
    if len(key) <= 8:
        return "••••"
    return f"••••{key[-4:]}"


def get_effective_settings_payload() -> dict[str, Any]:
    """Return UI-safe AI settings with masked keys and effective provider status."""
    from .client import resolve_provider

    rt = load_runtime_settings()
    openai_key = rt.get("openai_api_key") or getattr(settings, "OPENAI_API_KEY", "") or ""
    anthropic_key = rt.get("anthropic_api_key") or getattr(settings, "ANTHROPIC_API_KEY", "") or ""
    local_key = rt.get("local_api_key") or ""

    env_openai_base = getattr(settings, "AI_OPENAI_BASE_URL", DEFAULT_OPENAI_BASE)
    env_openai_model = getattr(settings, "AI_MODEL_OPENAI", "gpt-4o")
    openai_base_url = rt.get("openai_base_url") or env_openai_base
    openai_model = rt.get("openai_model") or env_openai_model
    # Avoid stale OpenAI defaults shadowing an OpenRouter key/base from .env
    if openai_key.startswith("sk-or-") and openai_base_url == DEFAULT_OPENAI_BASE and "openrouter.ai" in env_openai_base:
        openai_base_url = env_openai_base
        if openai_model == "gpt-4o" and env_openai_model:
            openai_model = env_openai_model

    mode = str(rt.get("mode") or getattr(settings, "AI_PROVIDER", "auto") or "auto").strip().lower()
    active = resolve_provider()

    return {
        "mode": mode,
        "ollama_base_url": rt.get("ollama_base_url") or DEFAULT_OLLAMA_BASE,
        "ollama_model": rt.get("ollama_model") or "qwen2.5-coder:7b",
        "lmstudio_base_url": rt.get("lmstudio_base_url") or DEFAULT_LMSTUDIO_BASE,
        "lmstudio_model": rt.get("lmstudio_model") or "",
        "local_base_url": rt.get("local_base_url") or "http://127.0.0.1:8080/v1",
        "local_model": rt.get("local_model") or "",
        "openai_base_url": openai_base_url,
        "openai_model": openai_model,
        "anthropic_model": rt.get("anthropic_model") or getattr(settings, "AI_MODEL_ANTHROPIC", "claude-3-5-sonnet-latest"),
        "json_mode": bool(rt["json_mode"]) if "json_mode" in rt else bool(getattr(settings, "AI_OPENAI_JSON_MODE", True)),
        "max_tokens": int(rt.get("max_tokens") or getattr(settings, "AI_MAX_TOKENS", 4096)),
        "timeout_seconds": int(rt.get("timeout_seconds") or getattr(settings, "AI_TIMEOUT_SECONDS", 120)),
        "has_openai_key": bool(openai_key),
        "openai_key_masked": _mask_key(openai_key),
        "has_anthropic_key": bool(anthropic_key),
        "anthropic_key_masked": _mask_key(anthropic_key),
        "has_local_key": bool(local_key),
        "active": {
            "available": active is not None,
            "provider": active.provider if active else "static_only",
            "model": active.model if active else "",
            "is_offline": active.provider in {"ollama", "lmstudio", "local"} if active else True,
            "base_url": active.base_url if active else "",
        },
        "recommended_offline_models": RECOMMENDED_OFFLINE_MODELS,
        "cloud_presets": CLOUD_PROVIDER_PRESETS,
        "anthropic_models": ANTHROPIC_PRESET_MODELS,
    }


def normalize_openai_base(url: str) -> str:
    """Ensure local Ollama/LM Studio root URLs resolve to an OpenAI `/v1` base."""
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned:
        return ""
    if cleaned.endswith("/chat/completions"):
        cleaned = cleaned[: -len("/chat/completions")]
    if not cleaned.endswith("/v1") and not cleaned.endswith("/v1beta") and "/v1/" not in cleaned:
        # Append /v1 only when user supplied bare host:port like http://127.0.0.1:11434
        from urllib.parse import urlparse

        parsed = urlparse(cleaned)
        if not parsed.path or parsed.path == "/":
            cleaned = f"{cleaned}/v1"
    return cleaned


def discover_local_models(
    ollama_url: str | None = None,
    lmstudio_url: str | None = None,
    timeout: float = 1.5,
) -> dict[str, Any]:
    """Probe local Ollama and LM Studio servers for available offline models."""
    rt = load_runtime_settings()
    o_base = (ollama_url or rt.get("ollama_base_url") or DEFAULT_OLLAMA_BASE).strip().rstrip("/")
    if o_base.endswith("/v1"):
        o_base = o_base[:-3]
    l_base = (lmstudio_url or rt.get("lmstudio_base_url") or DEFAULT_LMSTUDIO_BASE).strip().rstrip("/")
    if l_base.endswith("/v1"):
        l_base = l_base[:-3]

    ollama_info: dict[str, Any] = {
        "running": False,
        "url": o_base,
        "models": [],
        "error": "",
    }
    try:
        resp = requests.get(f"{o_base}/api/tags", timeout=timeout)
        if resp.status_code == 200:
            ollama_info["running"] = True
            items = resp.json().get("models", []) or []
            ollama_info["models"] = [
                {
                    "id": m.get("name") or m.get("model") or "",
                    "size_gb": round((m.get("size") or 0) / (1024**3), 1),
                    "parameter_size": (m.get("details") or {}).get("parameter_size", ""),
                }
                for m in items
                if m.get("name") or m.get("model")
            ]
        else:
            ollama_info["error"] = f"HTTP {resp.status_code}"
    except requests.RequestException as exc:
        ollama_info["error"] = str(exc)[:180]

    lmstudio_info: dict[str, Any] = {
        "running": False,
        "url": l_base,
        "models": [],
        "error": "",
    }
    try:
        resp = requests.get(f"{l_base}/v1/models", timeout=timeout)
        if resp.status_code == 200:
            lmstudio_info["running"] = True
            items = resp.json().get("data", []) or []
            lmstudio_info["models"] = [
                {"id": m.get("id", "")}
                for m in items
                if m.get("id")
            ]
        else:
            lmstudio_info["error"] = f"HTTP {resp.status_code}"
    except requests.RequestException as exc:
        lmstudio_info["error"] = str(exc)[:180]

    return {
        "ollama": ollama_info,
        "lmstudio": lmstudio_info,
        "recommended_offline_models": RECOMMENDED_OFFLINE_MODELS,
    }


def fetch_provider_models(
    mode: str,
    base_url: str = "",
    api_key: str = "",
    timeout: float = 4.0,
) -> dict[str, Any]:
    """Fetch live model IDs from any configured local or cloud provider."""
    rt = load_runtime_settings()
    choice = (mode or "openai").strip().lower()

    if choice == "ollama":
        disc = discover_local_models(ollama_url=base_url or None, timeout=timeout)
        info = disc["ollama"]
        models = [m["id"] for m in info["models"]]
        return {
            "ok": info["running"],
            "models": models or [m["id"] for m in RECOMMENDED_OFFLINE_MODELS],
            "source": "live" if info["running"] and models else "preset",
            "error": info["error"],
        }

    if choice == "lmstudio":
        disc = discover_local_models(lmstudio_url=base_url or None, timeout=timeout)
        info = disc["lmstudio"]
        models = [m["id"] for m in info["models"]]
        return {
            "ok": info["running"],
            "models": models or ["local-model"],
            "source": "live" if info["running"] and models else "preset",
            "error": info["error"],
        }

    if choice == "anthropic":
        key = (
            (api_key if api_key and not api_key.startswith("••••") else "")
            or rt.get("anthropic_api_key")
            or getattr(settings, "ANTHROPIC_API_KEY", "")
            or ""
        )
        if not key:
            return {
                "ok": False,
                "models": ANTHROPIC_PRESET_MODELS,
                "source": "preset",
                "error": "Enter or save an Anthropic API key to fetch live models.",
            }
        try:
            resp = requests.get(
                "https://api.anthropic.com/v1/models",
                headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
                timeout=timeout,
            )
            if resp.status_code == 200:
                ids = [m.get("id", "") for m in (resp.json().get("data") or []) if m.get("id")]
                return {
                    "ok": True,
                    "models": ids or ANTHROPIC_PRESET_MODELS,
                    "source": "live" if ids else "preset",
                    "error": "",
                }
            return {
                "ok": False,
                "models": ANTHROPIC_PRESET_MODELS,
                "source": "preset",
                "error": f"HTTP {resp.status_code}",
            }
        except requests.RequestException as exc:
            return {
                "ok": False,
                "models": ANTHROPIC_PRESET_MODELS,
                "source": "preset",
                "error": str(exc)[:180],
            }

    resolved_base = normalize_openai_base(
        base_url
        or (rt.get("local_base_url") if choice == "local" else rt.get("openai_base_url"))
        or getattr(settings, "AI_OPENAI_BASE_URL", DEFAULT_OPENAI_BASE)
    )
    key = (
        (api_key if api_key and not api_key.startswith("••••") else "")
        or (rt.get("local_api_key") if choice == "local" else rt.get("openai_api_key"))
        or getattr(settings, "OPENAI_API_KEY", "")
        or ""
    )
    headers = {}
    if key:
        headers["Authorization"] = f"Bearer {key}"

    preset_models: list[str] = []
    for preset in CLOUD_PROVIDER_PRESETS.values():
        if preset["base_url"].rstrip("/") in resolved_base:
            preset_models = list(preset["models"])
            break
    if not preset_models:
        preset_models = (
            ["local-model"]
            if choice == "local"
            else list(CLOUD_PROVIDER_PRESETS["openai"]["models"])
        )

    if not resolved_base:
        return {"ok": False, "models": preset_models, "source": "preset", "error": "Missing base URL"}

    try:
        resp = requests.get(f"{resolved_base.rstrip('/')}/models", headers=headers, timeout=timeout)
        if resp.status_code == 200:
            raw_data = resp.json().get("data") or []
            ids = [m.get("id", "") for m in raw_data if m.get("id")]
            if "openrouter.ai" in resolved_base and len(ids) > 40:
                prioritized = [m for m in ids if ":free" in m or "coder" in m.lower()]
                others = [m for m in ids if m not in set(prioritized)]
                ids = (prioritized + others)[:120]
            return {
                "ok": True,
                "models": ids or preset_models,
                "source": "live" if ids else "preset",
                "error": "",
            }
        return {
            "ok": False,
            "models": preset_models,
            "source": "preset",
            "error": f"HTTP {resp.status_code}",
        }
    except requests.RequestException as exc:
        return {
            "ok": False,
            "models": preset_models,
            "source": "preset",
            "error": str(exc)[:180],
        }
