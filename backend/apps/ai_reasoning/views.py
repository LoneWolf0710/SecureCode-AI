"""REST endpoints for desktop health and hybrid offline/online AI engine settings."""
from __future__ import annotations

import time

from django.conf import settings
from rest_framework import permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView

from .ai_config import (
    discover_local_models,
    fetch_provider_models,
    get_effective_settings_payload,
    save_runtime_settings,
)
from .client import LLMError, complete, resolve_provider


class HealthCheckView(APIView):
    """GET /api/health — unauthenticated readiness probe for the desktop launcher."""

    permission_classes = [permissions.AllowAny]
    authentication_classes = []

    def get(self, request):
        return Response(
            {
                "status": "ok",
                "desktop": bool(getattr(settings, "IS_DESKTOP", False)),
            },
            status=status.HTTP_200_OK,
        )


class AISettingsView(APIView):
    """GET/PUT /api/ai/settings — inspect and persist offline/online AI config."""

    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        return Response(get_effective_settings_payload(), status=status.HTTP_200_OK)

    def put(self, request):
        if not isinstance(request.data, dict):
            return Response(
                {"detail": "Expected a JSON object."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            save_runtime_settings(request.data)
        except (ValueError, TypeError) as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        except RuntimeError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
        return Response(get_effective_settings_payload(), status=status.HTTP_200_OK)


class LocalModelsDiscoveryView(APIView):
    """GET /api/ai/local-models — probe Ollama & LM Studio on localhost."""

    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        ollama_url = request.query_params.get("ollama_url") or None
        lmstudio_url = request.query_params.get("lmstudio_url") or None
        return Response(
            discover_local_models(ollama_url=ollama_url, lmstudio_url=lmstudio_url),
            status=status.HTTP_200_OK,
        )


class FetchProviderModelsView(APIView):
    """POST /api/ai/models — fetch live or preset model IDs for a provider."""

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        data = request.data if isinstance(request.data, dict) else {}
        mode = str(data.get("mode") or "openai")
        base_url = str(data.get("base_url") or "")
        api_key = str(data.get("api_key") or "")
        return Response(
            fetch_provider_models(mode=mode, base_url=base_url, api_key=api_key),
            status=status.HTTP_200_OK,
        )


class AITestConnectionView(APIView):
    """POST /api/ai/test — run a tiny live probe against the selected AI provider."""

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        override = request.data if isinstance(request.data, dict) and request.data else None
        config = resolve_provider(override=override)
        if config is None:
            return Response(
                {
                    "ok": False,
                    "provider": "static_only",
                    "model": "",
                    "error": "No AI model configured (Static-Only mode active).",
                },
                status=status.HTTP_200_OK,
            )

        t0 = time.monotonic()
        try:
            reply = complete(
                "You are a connectivity check. Reply only with valid JSON: {\"ok\": true}.",
                "Ping.",
                override_config=override,
            )
            latency_ms = int((time.monotonic() - t0) * 1000)
            return Response(
                {
                    "ok": True,
                    "provider": config.provider,
                    "model": config.model,
                    "latency_ms": latency_ms,
                    "reply_preview": reply.strip()[:160],
                },
                status=status.HTTP_200_OK,
            )
        except LLMError as exc:
            latency_ms = int((time.monotonic() - t0) * 1000)
            return Response(
                {
                    "ok": False,
                    "provider": config.provider,
                    "model": config.model,
                    "latency_ms": latency_ms,
                    "error": str(exc),
                },
                status=status.HTTP_200_OK,
            )
