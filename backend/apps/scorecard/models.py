"""Data model for the objective 5-dimension scorecard (guide §3, §7).

Scores are computed on a deterministic 0-100 scale:
  Final Score = (S + M + E + A + H) / 5
"""
import uuid

from django.db import models


class Scorecard(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    submission = models.OneToOneField(
        "submissions.Submission", on_delete=models.CASCADE, related_name="scorecard"
    )
    composite_score = models.FloatField(default=100.0)
    security_score = models.FloatField(default=100.0)
    maintainability_score = models.FloatField(default=100.0)
    efficiency_score = models.FloatField(default=100.0)
    architecture_score = models.FloatField(default=100.0)
    edge_case_score = models.FloatField(default=100.0)
    rubric_summary = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"Scorecard {self.composite_score:.1f} for Submission {self.submission_id}"

    @property
    def radar_coordinates(self) -> list[dict]:
        """Provides Recharts-friendly radar chart coordinates (guide §3, §9)."""
        BENCHMARKS = {
            "Security": 85.0,
            "Maintainability": 80.0,
            "Efficiency": 75.0,
            "Architecture": 80.0,
            "Edge-Case Handling": 70.0,
        }
        return [
            {
                "axis": "Security",
                "dimension": "Security",
                "score": round(self.security_score, 1),
                "benchmark": BENCHMARKS["Security"],
                "fullMark": 100,
            },
            {
                "axis": "Maintainability",
                "dimension": "Maintainability",
                "score": round(self.maintainability_score, 1),
                "benchmark": BENCHMARKS["Maintainability"],
                "fullMark": 100,
            },
            {
                "axis": "Efficiency",
                "dimension": "Efficiency",
                "score": round(self.efficiency_score, 1),
                "benchmark": BENCHMARKS["Efficiency"],
                "fullMark": 100,
            },
            {
                "axis": "Architecture",
                "dimension": "Architecture",
                "score": round(self.architecture_score, 1),
                "benchmark": BENCHMARKS["Architecture"],
                "fullMark": 100,
            },
            {
                "axis": "Edge-Cases",
                "dimension": "Edge-Case Handling",
                "score": round(self.edge_case_score, 1),
                "benchmark": BENCHMARKS["Edge-Case Handling"],
                "fullMark": 100,
            },
        ]
