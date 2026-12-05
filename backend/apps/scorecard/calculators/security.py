"""Security dimension calculator (guide §3).

Formula:
  Security = 100 - sum(Confirmed Vulnerability Penalties)
  Critical = -25 pts
  High = -15 pts
  Medium = -8 pts
  Low = -3 pts
  Info = 0 pts

Rules:
- Unproven AI-only findings (confidence: pending_proof) do NOT penalize until confirmed.
- Dismissed findings do NOT penalize.
- Clamped between 0 and 100.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from apps.submissions.models import Confidence, Severity


PENALTY_MAP = {
    Severity.CRITICAL: 25.0,
    Severity.HIGH: 15.0,
    Severity.MEDIUM: 8.0,
    Severity.LOW: 3.0,
    Severity.INFO: 0.0,
}


@dataclass
class SecurityDimensionResult:
    score: float
    penalties_applied: list[dict] = field(default_factory=list)
    findings_penalized: int = 0
    findings_exempt: int = 0


def calculate_security(findings) -> SecurityDimensionResult:
    total_penalty = 0.0
    penalties_applied = []
    penalized_count = 0
    exempt_count = 0

    for finding in findings:
        # Dismissed findings are false positives -> no penalty
        if getattr(finding, "dismissed", False):
            exempt_count += 1
            continue

        # AI-only findings pending proof -> no penalty
        if getattr(finding, "confidence", "") == Confidence.PENDING_PROOF:
            exempt_count += 1
            continue

        severity = getattr(finding, "severity", "")
        penalty = PENALTY_MAP.get(severity, 0.0)
        if penalty > 0:
            total_penalty += penalty
            penalized_count += 1
            penalties_applied.append(
                {
                    "finding_id": str(getattr(finding, "id", "")),
                    "cwe_id": getattr(finding, "cwe_id", ""),
                    "title": getattr(finding, "title", ""),
                    "severity": severity,
                    "penalty": penalty,
                }
            )

    score = max(0.0, min(100.0, 100.0 - total_penalty))
    return SecurityDimensionResult(
        score=round(score, 1),
        penalties_applied=penalties_applied,
        findings_penalized=penalized_count,
        findings_exempt=exempt_count,
    )
