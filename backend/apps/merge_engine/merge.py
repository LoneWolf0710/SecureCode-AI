"""Merge & confidence engine (guide FR-4 / §2.3).

Two reconciliations happen here, in order:

1. **Static-vs-static** — Bandit and Semgrep routinely report the same sink with
   the same CWE and different severities. Collapsing them before persistence
   stops one defect being counted (and later scored) twice, and keeps the worst
   severity of the pair.
2. **AI-vs-static** — the fuzzy matcher tags each result `both`, `ai_only`, or
   `static_only` and applies the confidence matrix.

Confidence matrix (guide §2.3):
  both        -> high            (corroborated by an independent analyzer)
  static_only -> high            (known deterministic pattern)
  ai_only     -> pending_proof   (waits for the sandbox, Phase 3)
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace

from apps.static_crosscheck.normalize import NormalizedFinding
from apps.static_crosscheck.taxonomy import UNKNOWN_CWE

from .matcher import (
    LINE_WINDOW,
    are_findings_equivalent,
    match_priority,
    max_severity,
)

MAX_EXPLANATION_LEN = 4000


@dataclass
class MergeReport:
    """Merged findings plus the tallies that drive the scan summary."""

    findings: list[NormalizedFinding] = field(default_factory=list)
    both: int = 0
    ai_only: int = 0
    static_only: int = 0
    static_collapsed: int = 0

    @property
    def total(self) -> int:
        return len(self.findings)


def reconcile_static_findings(
    findings: list[NormalizedFinding], window: int = LINE_WINDOW
) -> tuple[list[NormalizedFinding], int]:
    """Collapse cross-tool duplicates; return (kept findings, collapse count)."""
    kept: list[NormalizedFinding] = []
    collapsed = 0
    for finding in findings:
        match_index = next(
            (
                index
                for index, existing in enumerate(kept)
                if _is_static_duplicate(existing, finding, window)
            ),
            None,
        )
        if match_index is None:
            kept.append(finding)
        else:
            kept[match_index] = _combine_static(kept[match_index], finding)
            collapsed += 1
    return kept, collapsed


def merge_findings(
    ai_findings: list[NormalizedFinding],
    static_findings: list[NormalizedFinding],
    window: int = LINE_WINDOW,
) -> MergeReport:
    """Reconcile static findings, then pair them against AI candidates."""
    static_kept, collapsed = reconcile_static_findings(static_findings, window)

    ai_remaining = list(ai_findings)
    merged: list[NormalizedFinding] = []
    both = 0

    for static in static_kept:
        candidates = [
            (match_priority(static, ai), index)
            for index, ai in enumerate(ai_remaining)
            if are_findings_equivalent(static, ai, window)
        ]
        if not candidates:
            merged.append(static)  # static_only, confidence already "high"
            continue
        _, index = min(candidates)
        merged.append(_merge_pair(static, ai_remaining.pop(index)))
        both += 1

    merged.extend(ai_remaining)  # ai_only: source "ai", confidence pending_proof

    return MergeReport(
        findings=merged,
        both=both,
        ai_only=len(ai_remaining),
        static_only=len(static_kept) - both,
        static_collapsed=collapsed,
    )


def _is_static_duplicate(
    finding_a: NormalizedFinding, finding_b: NormalizedFinding, window: int
) -> bool:
    # Two different rules from the same tool are distinct findings even when
    # they land on the same line; corroboration across tools is what collapses.
    if finding_a.tool == finding_b.tool and finding_a.raw_rule_id != finding_b.raw_rule_id:
        return False
    return are_findings_equivalent(finding_a, finding_b, window)


def _combine_static(
    primary: NormalizedFinding, duplicate: NormalizedFinding
) -> NormalizedFinding:
    """Fold a duplicate into the primary, keeping the louder signal."""
    return replace(
        primary,
        severity=max_severity(primary.severity, duplicate.severity),
        line_end=max(primary.line_end, duplicate.line_end),
        tool=_join(primary.tool, duplicate.tool, separator="+"),
        raw_rule_id=_join(primary.raw_rule_id, duplicate.raw_rule_id, separator="|"),
        explanation=_merge_text(primary.explanation, duplicate.explanation),
        exploit_hypothesis=(
            primary.exploit_hypothesis or duplicate.exploit_hypothesis
        ),
        owasp_category=primary.owasp_category or duplicate.owasp_category,
        snippet=primary.snippet or duplicate.snippet,
    )


def _merge_pair(
    static: NormalizedFinding, ai: NormalizedFinding
) -> NormalizedFinding:
    """A corroborated finding: deterministic location, AI's exploit hypothesis."""
    return replace(
        static,
        # The deterministic analyzer wins the CWE debate; the model only fills
        # in when the tool had no taxonomy mapping.
        cwe_id=static.cwe_id if static.cwe_id != UNKNOWN_CWE else ai.cwe_id,
        owasp_category=static.owasp_category or ai.owasp_category,
        line_start=static.line_start,
        line_end=max(static.line_end, ai.line_end, static.line_start),
        severity=max_severity(static.severity, ai.severity),
        source="both",
        confidence="high",
        explanation=_merge_text(static.explanation, ai.explanation),
        exploit_hypothesis=ai.exploit_hypothesis or static.exploit_hypothesis,
        enclosing_symbol=static.enclosing_symbol or ai.enclosing_symbol,
        tool=_join(static.tool, ai.tool, separator="+"),
        raw_rule_id=static.raw_rule_id,
        snippet=static.snippet or ai.snippet,
    )


def _join(first: str, second: str, separator: str) -> str:
    """Order-preserving union: '' + 'bandit' + 'semgrep' -> 'bandit+semgrep'."""
    parts: list[str] = []
    for value in (first, second):
        for part in str(value or "").split(separator):
            part = part.strip()
            if part and part not in parts:
                parts.append(part)
    return separator.join(parts)[:255]


def _merge_text(first: str, second: str) -> str:
    if not second or second in first:
        return first
    if not first or first in second:
        return second
    return f"{first}\n{second}"[:MAX_EXPLANATION_LEN]
