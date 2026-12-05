"""Safe search-and-replace patch primitives for Phase 4 (FR-6).

This slice operates on source strings: callers decide how a patch is persisted
and presented. It supports polyglot syntax validation across Python (stdlib AST),
JavaScript (V8/node or delimiter balance), TypeScript, Java, and Go (balanced structural
delimiters). Other languages are rejected until their parser-backed validators are wired.
"""
from __future__ import annotations

import ast
import subprocess
from dataclasses import dataclass
from typing import Literal

SUPPORTED_LANGUAGES = {"python", "javascript", "typescript", "java", "go"}

PatchErrorCode = Literal[
    "unsupported_language",
    "empty_search_block",
    "search_block_not_found",
    "search_block_ambiguous",
    "invalid_patched_syntax",
]


class PatchError(ValueError):
    """A patch was unsafe or could not be applied without ambiguity."""

    def __init__(self, code: PatchErrorCode, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class PatchResult:
    """A validated patch result; the input source is never mutated."""

    source: str
    target_language: str
    replacements: int = 1


def _validate_balanced_delimiters(source: str, language: str) -> None:
    stack: list[tuple[str, int]] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    opening = set(pairs.values())
    in_str: str | None = None
    i = 0
    n = len(source)
    line_num = 1

    while i < n:
        c = source[i]
        if c == "\n":
            line_num += 1

        if in_str:
            if c == "\\":
                i += 2
                continue
            elif c == in_str:
                in_str = None
        else:
            if c == "/" and i + 1 < n and source[i + 1] == "/":
                while i < n and source[i] != "\n":
                    i += 1
                continue
            elif c == "/" and i + 1 < n and source[i + 1] == "*":
                i += 2
                while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                    if source[i] == "\n":
                        line_num += 1
                    i += 1
                i += 2
                continue
            elif c in ('"', "'", "`"):
                in_str = c
            elif c in opening:
                stack.append((c, line_num))
            elif c in pairs:
                expected = pairs[c]
                if not stack:
                    raise PatchError(
                        "invalid_patched_syntax",
                        f"patched {language.capitalize()} source has unmatched '{c}' at line {line_num}",
                    )
                top_char, top_line = stack.pop()
                if top_char != expected:
                    raise PatchError(
                        "invalid_patched_syntax",
                        f"patched {language.capitalize()} source has mismatched '{c}' at line {line_num} (opened '{top_char}' at line {top_line})",
                    )
        i += 1

    if in_str:
        raise PatchError(
            "invalid_patched_syntax",
            f"patched {language.capitalize()} source has unclosed string literal starting with {in_str}",
        )
    if stack:
        top_char, top_line = stack[-1]
        raise PatchError(
            "invalid_patched_syntax",
            f"patched {language.capitalize()} source has unclosed '{top_char}' at line {top_line}",
        )


def _validate_syntax(source: str, language: str) -> None:
    if language == "python":
        try:
            ast.parse(source)
        except SyntaxError as exc:
            location = f"line {exc.lineno}" if exc.lineno is not None else "unknown line"
            raise PatchError(
                "invalid_patched_syntax",
                f"patched Python source is not syntactically valid at {location}: {exc.msg}",
            ) from exc
    elif language == "javascript":
        try:
            res = subprocess.run(
                ["node", "--check"],
                input=source.encode("utf-8"),
                capture_output=True,
                timeout=5,
            )
            if res.returncode != 0:
                err = res.stderr.decode("utf-8", errors="replace").strip()
                for line in err.splitlines():
                    if "SyntaxError" in line:
                        raise PatchError(
                            "invalid_patched_syntax",
                            f"patched JavaScript source is not syntactically valid: {line}",
                        )
                raise PatchError(
                    "invalid_patched_syntax",
                    f"patched JavaScript source is not syntactically valid: {err[:150]}",
                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            _validate_balanced_delimiters(source, "javascript")
    elif language in {"typescript", "java", "go"}:
        _validate_balanced_delimiters(source, language)


def apply_search_replace(
    source: str,
    search_block: str,
    replace_block: str,
    target_language: str = "python",
) -> PatchResult:
    """Replace exactly one verbatim block and validate the resulting source.

    No normalization, fuzzy matching, or unified-diff handling is performed:
    matching is intentionally byte-for-byte at the Python string level.
    """
    language = (target_language or "").strip().lower()
    if language not in SUPPORTED_LANGUAGES:
        raise PatchError(
            "unsupported_language",
            f"syntax-validated patches are not yet supported for {language or 'unknown'}",
        )
    if not isinstance(search_block, str) or not search_block:
        raise PatchError("empty_search_block", "search_block must not be empty")

    match_count = 0
    offset = 0
    while True:
        offset = source.find(search_block, offset)
        if offset < 0:
            break
        match_count += 1
        offset += 1  # count overlapping occurrences too
    if match_count == 0:
        raise PatchError("search_block_not_found", "search_block was not found verbatim")
    if match_count > 1:
        raise PatchError(
            "search_block_ambiguous",
            f"search_block matched {match_count} times; expected exactly one match",
        )

    patched_source = source.replace(search_block, replace_block, 1)
    _validate_syntax(patched_source, language)

    return PatchResult(source=patched_source, target_language=language)
