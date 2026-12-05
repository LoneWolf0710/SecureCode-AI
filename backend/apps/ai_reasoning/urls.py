"""URLs for AI settings, local model discovery, and desktop health check."""
from django.urls import path

from .views import (
    AISettingsView,
    AITestConnectionView,
    FetchProviderModelsView,
    HealthCheckView,
    LocalModelsDiscoveryView,
)

urlpatterns = [
    path("health", HealthCheckView.as_view(), name="health-check"),
    path("ai/settings", AISettingsView.as_view(), name="ai-settings"),
    path("ai/local-models", LocalModelsDiscoveryView.as_view(), name="ai-local-models"),
    path("ai/models", FetchProviderModelsView.as_view(), name="ai-fetch-models"),
    path("ai/test", AITestConnectionView.as_view(), name="ai-test"),
]
