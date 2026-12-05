"""Edge-case handling dimension calculator (guide §3).

Formula:
  Edge-Case Score = (Guarded Inputs / Total Entry Points) * 100
  - Ratio of functions/methods that contain defensive checks:
    - null/None/falsy checks
    - type assertions or isinstance()
    - range or boundary checks
    - exception handling (try/except blocks)
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field


@dataclass
class EdgeCaseDimensionResult:
    score: float
    total_entry_points: int
    guarded_entry_points: int
    unguarded_functions: list[dict] = field(default_factory=list)


def _is_python_function_guarded(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Checks whether a function implements input validation or defensive guards."""
    if not fn_node.args.args:
        # 0-arg function has no parameters to guard
        return True

    param_names = {a.arg for a in fn_node.args.args if a.arg not in {"self", "cls"}}
    if not param_names:
        return True

    for node in ast.walk(fn_node):
        # 1. try/except block
        if isinstance(node, ast.Try):
            return True

        # 2. assert statement
        if isinstance(node, ast.Assert):
            return True

        # 3. isinstance check or type check
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in {"isinstance", "issubclass", "callable"}:
                return True

        # 4. If condition checking an input parameter
        if isinstance(node, ast.If):
            test = node.test
            # e.g. `if not x:` or `if x is None:` or `if x < 0:`
            for sub in ast.walk(test):
                if isinstance(sub, ast.Name) and sub.id in param_names:
                    return True
                if isinstance(sub, ast.Compare):
                    return True

    return False


def _heuristic_edge_cases(content: str) -> tuple[int, int]:
    functions = re.findall(r"\bfunction\b|\bdef\b|\bpublic\s+[\w<>]+\s+\w+\(", content)
    total = len(functions)
    if total == 0:
        return 0, 0
    guards = re.findall(r"\btry\s*\{|\bif\s*\([^)]*===?\s*null|\bif\s*\([^)]*===\s*undefined|\bassert\b", content)
    guarded = min(total, len(guards))
    return total, guarded


def calculate_edge_cases(artifacts) -> EdgeCaseDimensionResult:
    if not artifacts:
        return EdgeCaseDimensionResult(score=100.0, total_entry_points=0, guarded_entry_points=0)

    total_entry_points = 0
    guarded_entry_points = 0
    unguarded = []

    for artifact in artifacts:
        content = getattr(artifact, "content", "")
        language = getattr(artifact, "language", "")
        file_path = getattr(artifact, "file_path", "")

        if language == "python":
            try:
                tree = ast.parse(content)
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        total_entry_points += 1
                        if _is_python_function_guarded(node):
                            guarded_entry_points += 1
                        else:
                            unguarded.append(
                                {
                                    "file_path": file_path,
                                    "function": node.name,
                                    "line": node.lineno,
                                }
                            )
            except SyntaxError:
                pass
        else:
            tot, grd = _heuristic_edge_cases(content)
            total_entry_points += tot
            guarded_entry_points += grd

    if total_entry_points == 0:
        score = 100.0
    else:
        score = (guarded_entry_points / total_entry_points) * 100.0

    score = max(0.0, min(100.0, score))
    return EdgeCaseDimensionResult(
        score=round(score, 1),
        total_entry_points=total_entry_points,
        guarded_entry_points=guarded_entry_points,
        unguarded_functions=unguarded,
    )
