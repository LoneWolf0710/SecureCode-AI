from django.urls import path

from .views import (
    FindingDetailView,
    FindingDismissView,
    SubmissionAnalyticsView,
    SubmissionDetailView,
    SubmissionEventsView,
    SubmissionExportView,
    SubmissionFindingsView,
    SubmissionListCreateView,
)

urlpatterns = [
    path("submissions", SubmissionListCreateView.as_view(), name="submission-list"),
    path("submissions/analytics", SubmissionAnalyticsView.as_view(), name="submission-analytics"),
    path("submissions/<uuid:pk>", SubmissionDetailView.as_view(), name="submission-detail"),
    path(
        "submissions/<uuid:pk>/export",
        SubmissionExportView.as_view(),
        name="submission-export",
    ),
    path(
        "submissions/<uuid:pk>/events",
        SubmissionEventsView.as_view(),
        name="submission-events",
    ),
    path(
        "submissions/<uuid:pk>/findings",
        SubmissionFindingsView.as_view(),
        name="submission-findings",
    ),
    path("findings/<uuid:pk>", FindingDetailView.as_view(), name="finding-detail"),
    path(
        "findings/<uuid:pk>/dismiss",
        FindingDismissView.as_view(),
        name="finding-dismiss",
    ),
]
