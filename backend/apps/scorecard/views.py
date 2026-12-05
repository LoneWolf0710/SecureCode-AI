"""Views for the 5-dimension scorecard (guide §3, §8, FR-8)."""
from __future__ import annotations

import logging

from rest_framework import permissions, status
from rest_framework.exceptions import NotFound, PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.submissions.models import Submission

from .calculators import compute_scorecard
from .models import Scorecard
from .serializers import ScorecardSerializer

logger = logging.getLogger(__name__)


class SubmissionScorecardView(APIView):
    """GET /api/submissions/:id/scorecard — get or compute the 5-dimension scorecard."""

    permission_classes = [permissions.IsAuthenticated]

    def get_submission(self, pk, user):
        try:
            submission = Submission.objects.prefetch_related(
                "artifacts__symbols", "findings"
            ).get(pk=pk)
        except Submission.DoesNotExist:
            raise NotFound("Submission not found.")

        # Evaluators (Hiring Managers, Educators) and staff can view any scorecard
        if not (user.is_staff or user.is_evaluator or submission.user == user):
            raise PermissionDenied("You do not have permission to view this scorecard.")

        return submission

    def get(self, request, pk):
        submission = self.get_submission(pk, request.user)

        scorecard = Scorecard.objects.filter(submission=submission).first()
        if not scorecard:
            res = compute_scorecard(submission)
            scorecard = Scorecard.objects.create(
                submission=submission,
                composite_score=res.composite_score,
                security_score=res.security.score,
                maintainability_score=res.maintainability.score,
                efficiency_score=res.efficiency.score,
                architecture_score=res.architecture.score,
                edge_case_score=res.edge_case.score,
                rubric_summary=res.rubric_summary,
            )

        return Response(ScorecardSerializer(scorecard).data, status=status.HTTP_200_OK)

    def post(self, request, pk):
        """Force re-compute scorecard (e.g. after patch or dismissal)."""
        submission = self.get_submission(pk, request.user)

        res = compute_scorecard(submission)
        scorecard, _ = Scorecard.objects.update_or_create(
            submission=submission,
            defaults={
                "composite_score": res.composite_score,
                "security_score": res.security.score,
                "maintainability_score": res.maintainability.score,
                "efficiency_score": res.efficiency.score,
                "architecture_score": res.architecture.score,
                "edge_case_score": res.edge_case.score,
                "rubric_summary": res.rubric_summary,
            },
        )

        return Response(ScorecardSerializer(scorecard).data, status=status.HTTP_200_OK)
