"""Fuzzy finding equivalence (guide §2.3).

Static analyzers and LLMs rarely agree on a line number: Semgrep flags the
`cursor.execute(...)` sink while the model flags the f-string that builds the
query a few lines earlier. Two findings are equivalent when they are in the
same file, their CWEs are compatible (identical or share a parent class), and
they either live in the same enclosing symbol or sit within `LINE_WINDOW`
lines of each other.
"""
from __future__ import annotations

from apps.static_crosscheck.taxonomy import is_cwe_compatible

LINE_WINDOW = 5

# Index position = severity, so a lower rank is a worse finding.
SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_RANK = {severity: index for index, severity in enumerate(SEVERITY_ORDER)}


def normalize_path(path: str) -> str:
    return (path or "").replace("\\", "/").lstrip("./")


def are_findings_equivalent(finding_a, finding_b, window: int = LINE_WINDOW) -> bool:
    """Guide §2.3 matcher, unchanged in behavior."""
    if normalize_path(finding_a.file_path) != normalize_path(finding_b.file_path):
        return False

    # 1. CWE compatibility (exact match or same CWE parent class)
    if not is_cwe_compatible(finding_a.cwe_id, finding_b.cwe_id):
        return False

    # 2. Scope match (same enclosing function/class)
    if finding_a.enclosing_symbol and finding_b.enclosing_symbol:
        if finding_a.enclosing_symbol == finding_b.enclosing_symbol:
            return True

    # 3. Fuzzy line proximity window (within +/- 5 lines)
    return abs(finding_a.line_start - finding_b.line_start) <= window


def match_priority(finding_a, finding_b) -> tuple[int, int, int]:
    """Sort key for picking the best partner among several equivalent findings.

    Prefers a shared enclosing symbol, then the shortest line distance, then the
    earliest line — so pairing is deterministic for a given input order.
    """
    same_symbol = bool(
        finding_a.enclosing_symbol
        and finding_a.enclosing_symbol == finding_b.enclosing_symbol
    )
    return (
        0 if same_symbol else 1,
        abs(finding_a.line_start - finding_b.line_start),
        finding_b.line_start,
    )


def severity_rank(severity: str) -> int:
    return _RANK.get((severity or "").upper(), len(SEVERITY_ORDER))


def max_severity(*severities: str) -> str:
    """Worst (most severe) of the given severities.

    Resolves the Bandit-vs-Semgrep disagreement recorded as Phase 1 tech debt:
    B608 normalizes to LOW while Semgrep calls the same sink HIGH, and a merged
    finding must not lose the louder signal.
    """
    worst = min(
        (s for s in severities if s),
        key=severity_rank,
        default="INFO",
    )
    return (worst or "INFO").upper()
