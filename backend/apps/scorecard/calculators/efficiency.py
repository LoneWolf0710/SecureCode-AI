"""Efficiency dimension calculator (guide §3).

Formula:
  Efficiency = 100 - (Complexity Penalties + Anti-pattern Penalties)
  - Function with CC > 15: -5 pts each
  - Nested loops (O(n^2)): -10 pts each
  - Unindexed lookups or repeated operations in loops: -10 pts each
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field


@dataclass
class EfficiencyDimensionResult:
    score: float
    high_complexity_functions: list[dict] = field(default_factory=list)
    anti_patterns: list[dict] = field(default_factory=list)
    total_penalties: float = 0.0


def _analyze_python_efficiency(content: str, file_path: str) -> tuple[list[dict], list[dict], float]:
    high_cc = []
    anti_patterns = []
    penalties = 0.0

    try:
        tree = ast.parse(content)
    except SyntaxError:
        return high_cc, anti_patterns, penalties

    # 1. Check function cyclomatic complexity
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_cc = 1
            for child in ast.walk(node):
                if isinstance(child, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.IfExp)):
                    fn_cc += 1
                elif isinstance(child, ast.BoolOp):
                    fn_cc += len(child.values) - 1

            if fn_cc > 15:
                penalties += 5.0
                high_cc.append(
                    {
                        "file_path": file_path,
                        "function": node.name,
                        "line": node.lineno,
                        "cyclomatic_complexity": fn_cc,
                        "penalty": 5.0,
                    }
                )

    # 2. Check for nested loops (O(n^2))
    class LoopNestingVisitor(ast.NodeVisitor):
        def __init__(self):
            self.loop_depth = 0

        def visit_For(self, node):
            self.loop_depth += 1
            if self.loop_depth >= 2:
                anti_patterns.append(
                    {
                        "file_path": file_path,
                        "type": "nested_loop",
                        "description": f"Nested loop (O(n^{self.loop_depth}) complexity)",
                        "line": node.lineno,
                        "penalty": 10.0,
                    }
                )
            self.generic_visit(node)
            self.loop_depth -= 1

        def visit_While(self, node):
            self.loop_depth += 1
            if self.loop_depth >= 2:
                anti_patterns.append(
                    {
                        "file_path": file_path,
                        "type": "nested_loop",
                        "description": f"Nested loop (O(n^{self.loop_depth}) complexity)",
                        "line": node.lineno,
                        "penalty": 10.0,
                    }
                )
            self.generic_visit(node)
            self.loop_depth -= 1

    LoopNestingVisitor().visit(tree)

    # 3. Check for I/O or DB connection inside loop
    for node in ast.walk(tree):
        if isinstance(node, (ast.For, ast.While, ast.AsyncFor)):
            for inner in ast.walk(node):
                if isinstance(inner, ast.Call):
                    fn_name = ""
                    if isinstance(inner.func, ast.Name):
                        fn_name = inner.func.id
                    elif isinstance(inner.func, ast.Attribute):
                        fn_name = inner.func.attr

                    if fn_name in {"open", "connect"}:
                        anti_patterns.append(
                            {
                                "file_path": file_path,
                                "type": "io_in_loop",
                                "description": f"Resource opening ({fn_name}) inside loop body",
                                "line": getattr(inner, "lineno", node.lineno),
                                "penalty": 10.0,
                            }
                        )

    # Calculate penalties from anti-patterns
    for ap in anti_patterns:
        penalties += ap["penalty"]

    return high_cc, anti_patterns, penalties


def _analyze_heuristic_efficiency(content: str, file_path: str) -> tuple[list[dict], list[dict], float]:
    anti_patterns = []
    penalties = 0.0

    # Heuristic for nested loops in JS/TS/Java
    nested_loop_pattern = re.compile(r"for\s*\([^)]*\)\s*\{[^{}]*for\s*\([^)]*\)", re.S)
    matches = nested_loop_pattern.findall(content)
    if matches:
        penalties += 10.0 * len(matches)
        anti_patterns.append(
            {
                "file_path": file_path,
                "type": "nested_loop",
                "description": f"Detected {len(matches)} nested loop construct(s)",
                "penalty": 10.0 * len(matches),
            }
        )

    return [], anti_patterns, penalties


def calculate_efficiency(artifacts) -> EfficiencyDimensionResult:
    if not artifacts:
        return EfficiencyDimensionResult(score=100.0)

    total_penalties = 0.0
    all_high_cc = []
    all_anti_patterns = []

    for artifact in artifacts:
        content = getattr(artifact, "content", "")
        language = getattr(artifact, "language", "")
        file_path = getattr(artifact, "file_path", "")

        if language == "python":
            high_cc, anti_patterns, penalties = _analyze_python_efficiency(content, file_path)
        else:
            high_cc, anti_patterns, penalties = _analyze_heuristic_efficiency(content, file_path)

        total_penalties += penalties
        all_high_cc.extend(high_cc)
        all_anti_patterns.extend(anti_patterns)

    score = max(0.0, min(100.0, 100.0 - total_penalties))
    return EfficiencyDimensionResult(
        score=round(score, 1),
        high_complexity_functions=all_high_cc,
        anti_patterns=all_anti_patterns,
        total_penalties=total_penalties,
    )
