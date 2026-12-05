from django.urls import path

from .views import (
    ApplyPatchView,
    FindingPatchesListView,
    RemediateAllView,
    RemediateFindingView,
)

urlpatterns = [
    path("findings/<uuid:pk>/remediate", RemediateFindingView.as_view(), name="finding-remediate"),
    path("findings/<uuid:pk>/apply", ApplyPatchView.as_view(), name="finding-apply"),
    path("findings/<uuid:pk>/patches", FindingPatchesListView.as_view(), name="finding-patches"),
    path(
        "submissions/<uuid:pk>/remediate-all",
        RemediateAllView.as_view(),
        name="submission-remediate-all",
    ),
]
