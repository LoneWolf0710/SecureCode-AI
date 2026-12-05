"""AI reasoning orchestrator (guide FR-2).

Turns chunks into `NormalizedFinding`s. The LLM proposes *candidates*: every
finding it returns is persisted with `source="ai"` and
`confidence="pending_proof"` until the merge engine corroborates it with a
static tool or the sandbox proves it (guide §2.3 confidence matrix).

Failure policy mirrors the static runners: a missing API key or a chunk that
keeps violating the schema degrades the stage (recorded in `errors` and the
scan summary) instead of failing the submission.
"""
from __future__ import annotations

import logging
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from apps.static_crosscheck.normalize import NormalizedFinding
from apps.static_crosscheck.taxonomy import owasp_for_cwe

from .chunking import CodeChunk, FileContext, MODULE_SYMBOL
from .client import LLMError, complete, llm_available
from .prompts import SYSTEM_PROMPT, build_retry_prompt, build_user_prompt
from .validation import AISchemaError, parse_response, validate_findings

logger = logging.getLogger(__name__)


@dataclass
class AIReasoningResult:
    available: bool
    findings: list[NormalizedFinding] = field(default_factory=list)
    chunks_analyzed: int = 0
    errors: list[str] = field(default_factory=list)


def run_ai_reasoning(
    chunks: list[CodeChunk],
    contexts: dict[str, FileContext],
    max_retries: int | None = None,
) -> AIReasoningResult:
    """Analyze every chunk, returning normalized AI candidates.

    `contexts` is only used to resolve and clamp file paths / symbols, so this
    function performs no database access and is safe to run in a worker thread.
    """
    if not llm_available():
        return AIReasoningResult(
            available=False,
            errors=["no LLM API key configured (ANTHROPIC_API_KEY/OPENAI_API_KEY)"],
        )
    if not chunks:
        return AIReasoningResult(available=True)

    from django.conf import settings  # local: respects runtime overrides

    retries = settings.AI_MAX_RETRIES if max_retries is None else max_retries

    findings: list[NormalizedFinding] = []
    errors: list[str] = []
    analyzed = 0
    seen: set[tuple[str, str, int]] = set()

    def _run_one(chunk: CodeChunk):
        try:
            return chunk, _analyze_chunk(chunk, retries), None
        except (AISchemaError, LLMError) as exc:
            return chunk, None, exc

    max_workers = min(4, len(chunks))
    if max_workers <= 1:
        chunk_results = [_run_one(chunk) for chunk in chunks]
    else:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            chunk_results = list(pool.map(_run_one, chunks))

    for chunk, raw_findings, exc in chunk_results:
        if exc is not None or raw_findings is None:
            logger.warning(
                "AI reasoning skipped %s:%s-%s: %s",
                chunk.file_path,
                chunk.start_line,
                chunk.end_line,
                exc,
            )
            errors.append(f"{chunk.file_path}:{chunk.start_line}: {exc}")
            continue

        analyzed += 1
        for raw in raw_findings:
            finding = _to_normalized(raw, chunk, contexts)
            if finding is None:
                continue
            # Overlapping padding windows can surface the same defect twice.
            key = (finding.file_path, finding.cwe_id, finding.line_start)
            if key in seen:
                continue
            seen.add(key)
            findings.append(finding)

    return AIReasoningResult(
        available=True, findings=findings, chunks_analyzed=analyzed, errors=errors
    )


def _analyze_chunk(chunk: CodeChunk, retries: int) -> list[dict]:
    """One chunk -> validated raw findings, retrying once on schema violations."""
    prompt = build_user_prompt(chunk)
    last_error = ""
    for attempt in range(retries + 1):
        reply = complete(
            SYSTEM_PROMPT,
            build_retry_prompt(prompt, last_error) if last_error else prompt,
        )
        try:
            return validate_findings(parse_response(reply))
        except AISchemaError as exc:
            last_error = str(exc)
            logger.info(
                "schema violation on attempt %d for %s:%s: %s",
                attempt + 1,
                chunk.file_path,
                chunk.start_line,
                last_error,
            )
    raise AISchemaError(f"schema validation failed after {retries + 1} attempt(s): {last_error}")


def _to_normalized(
    raw: dict, chunk: CodeChunk, contexts: dict[str, FileContext]
) -> NormalizedFinding | None:
    context = _resolve_context(raw, chunk, contexts)
    line_start = _clamp(raw["line_start"], context.line_count)
    line_end = max(line_start, _clamp(raw["line_end"], context.line_count))

    reported_symbol = raw["enclosing_symbol"]
    if reported_symbol and context.has_symbol(reported_symbol):
        enclosing = reported_symbol
    else:
        enclosing = context.enclosing_symbol(line_start)
        if not enclosing and chunk.symbol != MODULE_SYMBOL:
            enclosing = chunk.symbol

    cwe_id = raw["cwe_id"]
    return NormalizedFinding(
        finding_id=_finding_id(context.file_path, cwe_id, line_start),
        cwe_id=cwe_id,
        owasp_category=owasp_for_cwe(cwe_id),
        title=raw["title"][:255],
        file_path=context.file_path,
        line_start=line_start,
        line_end=line_end,
        enclosing_symbol=enclosing,
        snippet=_snippet(context, line_start, line_end),
        severity=raw["severity"],
        source="ai",
        confidence="pending_proof",  # guide §2.3: AI-only awaits proof
        explanation=raw["explanation"],
        exploit_hypothesis=raw["exploit_hypothesis"],
        tool="ai",
        raw_rule_id="",
    )


def _resolve_context(
    raw: dict, chunk: CodeChunk, contexts: dict[str, FileContext]
) -> FileContext:
    """Match the reported path to a real artifact; fall back to the chunk's file.

    The model occasionally echoes an absolute path or a bare basename. Anything
    it hallucinates is discarded rather than creating a finding for a file that
    does not exist in the submission.
    """
    reported = raw.get("file_path", "")
    if reported and reported != chunk.file_path:
        if reported in contexts:
            return contexts[reported]
        basename = reported.rsplit("/", 1)[-1]
        for path, candidate in contexts.items():
            if path.rsplit("/", 1)[-1] == basename:
                return candidate
        logger.info(
            "AI reported unknown file %r; attributing finding to %s",
            reported,
            chunk.file_path,
        )
    return chunk.context


def _clamp(line: int, line_count: int) -> int:
    if line_count <= 0:
        return 1
    return max(1, min(line, line_count))


def _snippet(context: FileContext, line_start: int, line_end: int) -> str:
    """Bounded source excerpt so evidence panels stay readable."""
    end = min(line_end, line_start + 20)
    return "\n".join(context.lines[line_start - 1 : end]).strip()[:2000]


def _finding_id(file_path: str, cwe_id: str, line_start: int) -> str:
    """Deterministic per (file, CWE, line) so repeat candidates stay stable."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"{file_path}:{cwe_id}:{line_start}"))
