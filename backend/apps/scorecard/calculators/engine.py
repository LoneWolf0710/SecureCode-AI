"""Scorecard orchestration engine (guide §3).

Combines all 5 deterministic calculators into an audit-ready Scorecard:
  Final Score = (S + M + E + A + H) / 5
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .architecture import ArchitectureDimensionResult, calculate_architecture
from .edge_case import EdgeCaseDimensionResult, calculate_edge_cases
from .efficiency import EfficiencyDimensionResult, calculate_efficiency
from .maintainability import MaintainabilityDimensionResult, calculate_maintainability
from .security import SecurityDimensionResult, calculate_security


@dataclass
class ScorecardResult:
    composite_score: float
    security: SecurityDimensionResult
    maintainability: MaintainabilityDimensionResult
    efficiency: EfficiencyDimensionResult
    architecture: ArchitectureDimensionResult
    edge_case: EdgeCaseDimensionResult
    rubric_summary: dict

    @property
    def radar_coordinates(self) -> list[dict]:
        return [
            {"dimension": "Security", "score": self.security.score, "fullMark": 100},
            {"dimension": "Maintainability", "score": self.maintainability.score, "fullMark": 100},
            {"dimension": "Efficiency", "score": self.efficiency.score, "fullMark": 100},
            {"dimension": "Architecture", "score": self.architecture.score, "fullMark": 100},
            {"dimension": "Edge-Case Handling", "score": self.edge_case.score, "fullMark": 100},
        ]


def compute_scorecard(submission) -> ScorecardResult:
    """Compute deterministic 5-dimension scorecard for a submission."""
    artifacts = list(submission.artifacts.all())
    findings = list(submission.findings.all())

    sec_res = calculate_security(findings)
    maint_res = calculate_maintainability(artifacts)
    eff_res = calculate_efficiency(artifacts)
    arch_res = calculate_architecture(artifacts)
    edge_res = calculate_edge_cases(artifacts)

    composite = (
        sec_res.score + maint_res.score + eff_res.score + arch_res.score + edge_res.score
    ) / 5.0
    composite_score = round(max(0.0, min(100.0, composite)), 1)

    rubric_summary = {
        "security": asdict(sec_res),
        "maintainability": asdict(maint_res),
        "efficiency": asdict(eff_res),
        "architecture": asdict(arch_res),
        "edge_case": asdict(edge_res),
    }

    return ScorecardResult(
        composite_score=composite_score,
        security=sec_res,
        maintainability=maint_res,
        efficiency=eff_res,
        architecture=arch_res,
        edge_case=edge_res,
        rubric_summary=rubric_summary,
    )
