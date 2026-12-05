"""Maintainability dimension calculator (guide §3).

Calculates a normalized Maintainability Index (0-100 scale) based on:
- Halstead volume (V)
- Cyclomatic Complexity (CC)
- Source Lines of Code (LOC)

Normalized formula:
  MI_raw = 171 - 5.2 * ln(V) - 0.23 * CC - 16.2 * ln(LOC)
  MI_norm = max(0, min(100, MI_raw * (100 / 171)))
"""
from __future__ import annotations

import ast
import math
import re
from dataclasses import dataclass, field


@dataclass
class MaintainabilityDimensionResult:
    score: float
    average_cc: float
    total_loc: int
    files_analyzed: int
    file_details: list[dict] = field(default_factory=list)


def _python_metrics(content: str) -> tuple[int, int, float]:
    """Returns (loc, cc, halstead_volume) for Python code."""
    lines = [line.strip() for line in content.splitlines() if line.strip() and not line.strip().startswith("#")]
    loc = max(1, len(lines))

    try:
        tree = ast.parse(content)
    except SyntaxError:
        return loc, 1, float(loc * 10)

    # Cyclomatic complexity
    branches = 0
    operators_count = 0
    operands_count = 0
    unique_operators = set()
    unique_operands = set()

    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.IfExp)):
            branches += 1
        elif isinstance(node, ast.BoolOp):
            branches += len(node.values) - 1

        # Token categorization for Halstead
        node_type = type(node).__name__
        if isinstance(node, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Mod, ast.Pow, ast.Eq, ast.NotEq, ast.Lt, ast.Gt)):
            operators_count += 1
            unique_operators.add(node_type)
        elif isinstance(node, (ast.Name, ast.Constant)):
            operands_count += 1
            unique_operands.add(str(getattr(node, "value", getattr(node, "id", ""))))

    cc = max(1, branches + 1)
    N = operators_count + operands_count
    n = len(unique_operators) + len(unique_operands)

    if n > 1 and N > 0:
        volume = N * math.log2(n)
    else:
        volume = max(1.0, float(loc * 5))

    return loc, cc, max(1.0, volume)


def _heuristic_metrics(content: str) -> tuple[int, int, float]:
    """Heuristic fallback for JS/TS/Java source files."""
    lines = [line.strip() for line in content.splitlines() if line.strip() and not line.strip().startswith("//")]
    loc = max(1, len(lines))

    branch_keywords = re.findall(r"\b(if|else\s+if|for|while|case|catch)\b|\?|&&|\|\|", content)
    cc = max(1, len(branch_keywords) + 1)
    words = re.findall(r"\w+", content)
    n = max(2, len(set(words)))
    N = max(1, len(words))
    volume = max(1.0, N * math.log2(n))

    return loc, cc, volume


def calculate_maintainability(artifacts) -> MaintainabilityDimensionResult:
    if not artifacts:
        return MaintainabilityDimensionResult(
            score=100.0, average_cc=1.0, total_loc=0, files_analyzed=0
        )

    file_details = []
    total_loc = 0
    total_cc = 0
    weighted_mi_sum = 0.0

    for artifact in artifacts:
        content = getattr(artifact, "content", "")
        language = getattr(artifact, "language", "")
        file_path = getattr(artifact, "file_path", "")

        if language == "python":
            loc, cc, volume = _python_metrics(content)
        else:
            loc, cc, volume = _heuristic_metrics(content)

        total_loc += loc
        total_cc += cc

        # Raw Maintainability Index calculation
        try:
            mi_raw = 171.0 - 5.2 * math.log(volume) - 0.23 * cc - 16.2 * math.log(loc)
        except (ValueError, ZeroDivisionError):
            mi_raw = 85.0

        mi_normalized = max(0.0, min(100.0, mi_raw * (100.0 / 171.0)))
        weighted_mi_sum += mi_normalized * loc

        file_details.append(
            {
                "file_path": file_path,
                "loc": loc,
                "cyclomatic_complexity": cc,
                "maintainability_index": round(mi_normalized, 1),
            }
        )

    avg_cc = total_cc / max(1, len(artifacts))
    overall_score = weighted_mi_sum / max(1, total_loc)
    score = max(0.0, min(100.0, overall_score))

    return MaintainabilityDimensionResult(
        score=round(score, 1),
        average_cc=round(avg_cc, 1),
        total_loc=total_loc,
        files_analyzed=len(artifacts),
        file_details=file_details,
    )
