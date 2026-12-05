"""Celery pipeline task: static cross-check ∥ AI reasoning -> merge.

Flow: queued -> analyzing -> (static tools ∥ AI reasoning) -> normalize ->
merge & confidence -> persist Findings -> verifying (sandbox harnesses) ->
completed | failed.

The AI branch degrades to static-only when no API key is configured, and a
single chunk that keeps violating the schema is recorded as an error rather
than failing the submission. The sandbox stage degrades to `sandbox_skipped`
when Docker or an LLM key is unavailable, and a sandbox crash cannot fail the
submission.
"""
from __future__ import annotations

import logging
import shutil
import tempfile
import time
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path

from celery import shared_task
from django.db import transaction

from apps.ai_reasoning.chunking import build_chunks, build_contexts
from apps.ai_reasoning.reasoning import AIReasoningResult, run_ai_reasoning
from apps.merge_engine.merge import merge_findings
from apps.sandbox.verification import (
    SandboxVerificationReport,
    verify_submission,
)
from apps.static_crosscheck.normalize import (
    normalize_bandit,
    normalize_eslint,
    normalize_semgrep,
)
from apps.static_crosscheck.runners import run_all_static_tools

from .models import Finding, ScanEvent, Submission, SubmissionStatus

logger = logging.getLogger(__name__)


def _record_stage(submission: Submission, stage: str, message: str = "") -> None:
    submission.status = stage if stage in SubmissionStatus.values else submission.status
    submission.stage = stage
    submission.save(update_fields=["status", "stage", "updated_at"])
    ScanEvent.objects.create(submission=submission, stage=stage, message=message[:500])


def _restore_dismissals(submission: Submission, notes: dict) -> int:
    """Re-apply false-positive decisions after findings are rebuilt (FR-11)."""
    if not notes:
        return 0
    restored = []
    for finding in Finding.objects.filter(submission=submission):
        note = notes.get(finding.fingerprint)
        if note is None:
            continue
        finding.dismissed = True
        finding.dismissed_note = note
        restored.append(finding)
    if restored:
        Finding.objects.bulk_update(restored, ["dismissed", "dismissed_note"])
    return len(restored)


def _collect_ai(future: Future) -> AIReasoningResult:
    """Never let an AI-stage crash take the submission down with it."""
    try:
        return future.result()
    except Exception as exc:  # pragma: no cover - defensive boundary
        logger.exception("AI reasoning stage crashed")
        return AIReasoningResult(available=False, errors=[f"AI stage crashed: {exc}"])


def _run_sandbox_stage(submission: Submission) -> SandboxVerificationReport:
    """Prove or fail to prove AI-only findings; never take the scan down."""
    try:
        return verify_submission(submission)
    except Exception as exc:  # pragma: no cover - defensive boundary
        logger.exception("sandbox verification stage crashed")
        return SandboxVerificationReport(
            available=False, skipped_reason=f"sandbox stage crashed: {exc}"
        )


def _record_sandbox_stage(
    submission: Submission, report: SandboxVerificationReport
) -> None:
    if report.skipped_reason:
        _record_stage(submission, "sandbox_skipped", report.skipped_reason)
        return
    _record_stage(submission, "sandbox_complete", report.summary)


def _record_ai_stage(submission: Submission, ai_result: AIReasoningResult) -> None:
    if ai_result.available:
        _record_stage(
            submission,
            "ai_complete",
            f"{len(ai_result.findings)} AI candidate findings across "
            f"{ai_result.chunks_analyzed} chunk(s)",
        )
        return
    _record_stage(
        submission,
        "ai_skipped",
        "; ".join(ai_result.errors) or "AI reasoning unavailable",
    )


@shared_task(name="submissions.run_static_scan")
def run_static_scan(submission_id: str) -> dict:
    """Run the full analysis pipeline for one submission and persist findings."""
    started = time.monotonic()
    try:
        submission = Submission.objects.prefetch_related("artifacts__symbols").get(
            pk=submission_id
        )
    except Submission.DoesNotExist:
        logger.error("submission %s vanished before scan", submission_id)
        return {"error": "not_found"}

    _record_stage(
        submission, SubmissionStatus.ANALYZING, "Running static cross-check and AI reasoning"
    )

    # Symbol map for enclosing_symbol enrichment (file_path -> symbol dicts)
    symbols_by_file: dict[str, list] = {}
    artifacts = list(submission.artifacts.all())
    for artifact in artifacts:
        symbols_by_file[artifact.file_path] = [
            {"name": s.name, "start_line": s.start_line, "end_line": s.end_line}
            for s in artifact.symbols.all()
        ]

    workspace = Path(tempfile.mkdtemp(prefix=f"scan_{submission.pk}_"))
    counts: dict[str, int] = {"bandit": 0, "semgrep": 0}
    unavailable: list[str] = []
    errors: list[str] = []
    try:
        # Both branches read only in-memory artifact data, so they run concurrently.
        contexts = build_contexts(artifacts)
        chunks = build_chunks(contexts)
        with ThreadPoolExecutor(max_workers=2) as pool:
            static_future = pool.submit(run_all_static_tools, artifacts, workspace)
            ai_future = pool.submit(run_ai_reasoning, chunks, contexts)
            results = static_future.result()
            ai_result = _collect_ai(ai_future)

        normalized = []
        for result in results:
            if not result.available:
                unavailable.append(result.tool)
                continue
            if result.error and not result.raw:
                errors.append(f"{result.tool}: {result.error}")
            if result.tool == "bandit":
                batch = normalize_bandit(result.raw, symbols_by_file)
                counts["bandit"] = len(batch)
                normalized.extend(batch)
            elif result.tool == "semgrep":
                batch = normalize_semgrep(result.raw, symbols_by_file)
                counts["semgrep"] = len(batch)
                normalized.extend(batch)
            elif result.tool == "eslint":
                batch = normalize_eslint(result.raw, symbols_by_file)
                counts["eslint"] = len(batch)
                normalized.extend(batch)

        _record_stage(
            submission,
            "static_complete",
            f"{len(normalized)} raw static findings "
            f"(bandit={counts['bandit']}, semgrep={counts['semgrep']})",
        )
        _record_ai_stage(submission, ai_result)
        if ai_result.available:
            errors.extend(ai_result.errors)

        report = merge_findings(ai_result.findings, normalized)

        # Findings are rebuilt on every scan, so capture false-positive
        # decisions by fingerprint (file + CWE + line) before the rebuild.
        prior_dismissals = {
            finding.fingerprint: finding.dismissed_note
            for finding in Finding.objects.filter(
                submission=submission, dismissed=True
            )
        }

        with transaction.atomic():
            Finding.objects.filter(submission=submission).delete()
            Finding.objects.bulk_create(
                [
                    Finding(
                        submission=submission,
                        cwe_id=f.cwe_id,
                        owasp_category=f.owasp_category,
                        title=f.title[:255],
                        file_path=f.file_path,
                        line_start=f.line_start,
                        line_end=f.line_end,
                        enclosing_symbol=f.enclosing_symbol,
                        snippet=f.snippet,
                        severity=f.severity,
                        source=f.source,
                        confidence=f.confidence,
                        explanation=f.explanation,
                        exploit_hypothesis=f.exploit_hypothesis,
                        tool=f.tool,
                        raw_rule_id=f.raw_rule_id,
                    )
                    for f in report.findings
                ]
            )
            restored = _restore_dismissals(submission, prior_dismissals)

        # Phase 3: prove the AI-only candidates in an isolated container.
        _record_stage(
            submission,
            SubmissionStatus.VERIFYING,
            "Generating and running security-test harnesses for unproven findings",
        )
        sandbox_report = _run_sandbox_stage(submission)
        errors.extend(sandbox_report.errors)
        _record_sandbox_stage(submission, sandbox_report)

        duration_ms = int((time.monotonic() - started) * 1000)
        summary = (
            f"{report.total} findings "
            f"(both={report.both}, ai_only={report.ai_only}, "
            f"static_only={report.static_only}, collapsed={report.static_collapsed}) "
            f"in {duration_ms}ms"
        )
        if unavailable:
            summary += f"; unavailable tools: {', '.join(unavailable)}"
        if restored:
            summary += f"; {restored} dismissal(s) preserved"
        if sandbox_report.runs:
            summary += (
                f"; sandbox: {sandbox_report.confirmed}/{sandbox_report.runs} "
                "proven"
            )

        # Pre-compute scorecard on completion so it is immediately available
        try:
            from apps.scorecard.calculators import compute_scorecard
            from apps.scorecard.models import Scorecard

            scorecard_res = compute_scorecard(submission)
            Scorecard.objects.update_or_create(
                submission=submission,
                defaults={
                    "composite_score": scorecard_res.composite_score,
                    "security_score": scorecard_res.security.score,
                    "maintainability_score": scorecard_res.maintainability.score,
                    "efficiency_score": scorecard_res.efficiency.score,
                    "architecture_score": scorecard_res.architecture.score,
                    "edge_case_score": scorecard_res.edge_case.score,
                    "rubric_summary": scorecard_res.rubric_summary,
                },
            )
            summary += f"; scorecard: {scorecard_res.composite_score:.1f}/100"
        except Exception as sc_exc:
            logger.warning("Scorecard pre-computation deferred: %s", sc_exc)

        _record_stage(submission, SubmissionStatus.COMPLETED, summary)
        logger.info("scan %s complete: %s", submission_id, summary)
        return {
            "findings": report.total,
            "counts": counts,
            "unavailable": unavailable,
            "merge": {
                "both": report.both,
                "ai_only": report.ai_only,
                "static_only": report.static_only,
                "static_collapsed": report.static_collapsed,
            },
            "errors": errors,
            "sandbox": {
                "runs": sandbox_report.runs,
                "confirmed": sandbox_report.confirmed,
                "failed": sandbox_report.failed,
                "timed_out": sandbox_report.timed_out,
                "errored": sandbox_report.errored,
                "skipped": sandbox_report.skipped_reason,
            },
        }

    except Exception as exc:  # pipeline must never take the worker down
        logger.exception("scan failed for submission %s", submission_id)
        submission.refresh_from_db()
        submission.status = SubmissionStatus.FAILED
        submission.stage = "failed"
        submission.error_message = str(exc)[:2000]
        submission.save(update_fields=["status", "stage", "error_message", "updated_at"])
        ScanEvent.objects.create(
            submission=submission, stage="failed", message=str(exc)[:500]
        )
        return {"error": str(exc)}
    finally:
        shutil.rmtree(workspace, ignore_errors=True)


@shared_task(name="apps.submissions.tasks.purge_expired_data_task")
def purge_expired_data_task(retention_days: int = 30, dry_run: bool = False) -> dict:
    """Periodic Celery task enforcing corporate data retention policy."""
    from apps.submissions.retention import purge_expired_submissions

    logger.info("Executing periodic retention purge (window=%d days, dry_run=%s)", retention_days, dry_run)
    return purge_expired_submissions(retention_days=retention_days, dry_run=dry_run)
