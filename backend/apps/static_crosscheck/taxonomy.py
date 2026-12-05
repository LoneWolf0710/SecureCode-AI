"""Taxonomy lookup (guide §2.2): rule ID -> CWE, CWE -> OWASP, CWE parent classes.

Rule matching: exact match for short IDs (Bandit "B608", gosec "G101"),
longest-prefix match for dotted rule paths (Semgrep/ESLint).
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_MAP_PATH = Path(__file__).parent / "taxonomy_map.json"

UNKNOWN_CWE = "CWE-0"

# Umbrella CWEs that are ancestors of several unrelated defect classes. Sharing
# one of these is not evidence that two findings describe the same defect:
# CWE-74 (Injection) sits above XSS, SQLi *and* code injection, CWE-693
# (Protection Mechanism Failure) sits above weak crypto and bad certificate
# validation, CWE-20 (Improper Input Validation) sits above log injection and
# buffer overflow alike, and CWE-707/CWE-710 are categorization pillars with no
# specific defect semantics at all. They still count as a direct parent/child
# match, which is intentional.
GENERIC_CWE_ANCESTORS = frozenset(
    {"CWE-20", "CWE-74", "CWE-693", "CWE-707", "CWE-710"}
)


@lru_cache(maxsize=1)
def _load() -> dict:
    with _MAP_PATH.open(encoding="utf-8") as fh:
        return json.load(fh)


def map_rule_to_cwe(tool: str, rule_id: str) -> str:
    """Map a tool rule string to a normalized CWE id; falls back to prefixes."""
    table: dict[str, str] = _load().get(tool, {})
    if not rule_id:
        return UNKNOWN_CWE
    if rule_id in table:
        return table[rule_id]
    # Longest-prefix match for dotted rule paths (semgrep/eslint)
    best, best_len = None, 0
    for key, cwe in table.items():
        if rule_id == key or rule_id.startswith(key + ".") or rule_id.startswith(key + "/"):
            if len(key) > best_len:
                best, best_len = cwe, len(key)
    if best:
        return best
    # Last resort: trailing segment match (e.g. rule renamed but core intact)
    tail = rule_id.rsplit(".", 1)[-1]
    for key, cwe in table.items():
        if tail == key.rsplit(".", 1)[-1]:
            return cwe
    return UNKNOWN_CWE


def owasp_for_cwe(cwe_id: str) -> str:
    mapping: dict[str, str] = _load().get("cwe_owasp", {})
    return mapping.get(cwe_id, "")


def cwe_parents(cwe_id: str) -> list[str]:
    mapping: dict[str, list[str]] = _load().get("cwe_parents", {})
    return mapping.get(cwe_id, [])


def is_cwe_compatible(cwe_a: str, cwe_b: str) -> bool:
    """True when both CWEs are identical or share a parent class (guide §2.3)."""
    if cwe_a == UNKNOWN_CWE or cwe_b == UNKNOWN_CWE:
        return False
    if cwe_a == cwe_b:
        return True
    parents_a = set(cwe_parents(cwe_a))
    parents_b = set(cwe_parents(cwe_b))
    if cwe_b in parents_a or cwe_a in parents_b:
        return True
    shared = (parents_a & parents_b) - GENERIC_CWE_ANCESTORS
    return bool(shared)
