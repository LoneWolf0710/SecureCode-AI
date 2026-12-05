from rest_framework import serializers

from .models import Scorecard


class ScorecardSerializer(serializers.ModelSerializer):
    submission_id = serializers.UUIDField(source="submission.id", read_only=True)
    radar_coordinates = serializers.ReadOnlyField()

    class Meta:
        model = Scorecard
        fields = [
            "id",
            "submission_id",
            "composite_score",
            "security_score",
            "maintainability_score",
            "efficiency_score",
            "architecture_score",
            "edge_case_score",
            "radar_coordinates",
            "rubric_summary",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields
