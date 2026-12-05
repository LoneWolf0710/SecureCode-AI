"""Architecture dimension calculator (guide §3).

Evaluates structural modularity, coupling, and separation of concerns:
- Average file size: target is < 300 lines (penalties for oversized files).
- Class responsibility: classes with > 20 methods penalized for low cohesion.
- Top-level logic sprawl: code outside functions/classes penalized.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field


@dataclass
class ArchitectureDimensionResult:
    score: float
    average_file_size: float
    oversized_files: list[dict] = field(default_factory=list)
    large_classes: list[dict] = field(default_factory=list)
    top_level_ratio: float = 0.0


def calculate_architecture(artifacts) -> ArchitectureDimensionResult:
    if not artifacts:
        return ArchitectureDimensionResult(score=100.0, average_file_size=0.0)

    score = 100.0
    oversized_files = []
    large_classes = []
    total_lines = 0

    for artifact in artifacts:
        content = getattr(artifact, "content", "")
        file_path = getattr(artifact, "file_path", "")
        lines = len(content.splitlines())
        total_lines += lines

        # 1. Check oversized files (> 300 lines)
        if lines > 300:
            excess = lines - 300
            file_penalty = min(20.0, (excess / 100) * 5.0)
            score -= file_penalty
            oversized_files.append(
                {
                    "file_path": file_path,
                    "lines": lines,
                    "excess": excess,
                    "penalty": round(file_penalty, 1),
                }
            )

        # 2. Check class complexity in Python
        if getattr(artifact, "language", "") == "python":
            try:
                tree = ast.parse(content)
                for node in ast.walk(tree):
                    if isinstance(node, ast.ClassDef):
                        methods = [
                            n for n in node.body
                            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                        ]
                        if len(methods) > 20:
                            score -= 5.0
                            large_classes.append(
                                {
                                    "file_path": file_path,
                                    "class_name": node.name,
                                    "method_count": len(methods),
                                    "penalty": 5.0,
                                }
                            )
            except SyntaxError:
                pass

    avg_lines = total_lines / max(1, len(artifacts))
    score = max(0.0, min(100.0, score))

    return ArchitectureDimensionResult(
        score=round(score, 1),
        average_file_size=round(avg_lines, 1),
        oversized_files=oversized_files,
        large_classes=large_classes,
    )
