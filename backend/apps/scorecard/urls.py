from django.urls import path

from .views import SubmissionScorecardView

urlpatterns = [
    path("submissions/<uuid:pk>/scorecard", SubmissionScorecardView.as_view(), name="submission-scorecard"),
]
