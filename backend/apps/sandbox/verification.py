"""Sandbox verification stage (guide §2.4, FR-5).

Flow for every AI-only finding that is still awaiting proof:

    candidate -> LLM writes a security-test harness -> harness runs in an
    isolated container -> verdict + raw logs persisted -> confidence updated

Confidence policy (guide §2.3 / §2.4):

* `EXPLOIT_CONFIRMED` -> `verified`
* `TIMEOUT` / `ERROR`  -> unchanged (`pending_proof`); the finding is neither
  proven nor disproven, and the failed attempt is recorded for audit
* `EXPLOIT_FAILED`     -> unchanged. A harness that does not reproduce the
  exploit may simply be a badly written harness, so a negative result is not
  treated as a false-positive verdict; the run stays attached as evidence.

The stage degrades instead of failing the submission: no LLM key, no Docker
daemon, no image, or an unsupported language all return a report the pipeline
records as `sandbox_skipped` / errors.
"""
from __future__ import annotations

import logging
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from django.conf import settings

from apps.ai_reasoning.client import llm_available
from apps.submissions.models import Confidence

from .harness import HarnessError, generate_harness
from .models import RunType, SandboxRun, Verdict
from .runner import DockerSandboxExecutor, SandboxExecution, spec_for_language

logger = logging.getLogger(__name__)

MAX_LOG_CHARS = 20_000
SOURCE_PADDING_LINES = 40


@dataclass
class SandboxVerificationReport:
    """Outcome of the sandbox stage for one submission."""

    available: bool = True
    skipped_reason: str = ""
    runs: int = 0
    confirmed: int = 0
    failed: int = 0
    timed_out: int = 0
    errored: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def proven(self) -> int:
        return self.confirmed

    @property
    def summary(self) -> str:
        if self.skipped_reason:
            return self.skipped_reason
        parts = [
            f"{self.runs} harness run(s)",
            f"{self.confirmed} confirmed",
            f"{self.failed} not reproduced",
        ]
        if self.timed_out:
            parts.append(f"{self.timed_out} timed out")
        if self.errored:
            parts.append(f"{self.errored} errored")
        return ", ".join(parts)


def verify_submission(
    submission,
    executor=None,
    generator=None,
) -> SandboxVerificationReport:
    """Prove or fail to prove every unproven AI-only finding of `submission`."""
    generator = generator or generate_harness
    executor = executor or DockerSandboxExecutor()

    limit = max(0, int(settings.SANDBOX_MAX_FINDINGS))
    candidates = list(
        submission.findings.filter(
            confidence=Confidence.PENDING_PROOF, dismissed=False
        )[:limit]
    )
    if not candidates:
        return SandboxVerificationReport(
            available=True, skipped_reason="no ai-only findings awaiting proof"
        )
    if not llm_available():
        return SandboxVerificationReport(
            available=False,
            skipped_reason="no LLM API key for harness generation",
        )

    usable, reason = executor.available()
    if not usable:
        return SandboxVerificationReport(available=False, skipped_reason=reason)

    artifacts = {artifact.file_path: artifact for artifact in submission.artifacts.all()}
    report = SandboxVerificationReport()
    workspace = Path(tempfile.mkdtemp(prefix=f"sandbox_{submission.pk}_"))
    try:
        _materialize(artifacts.values(), workspace)
        for finding in candidates:
            _verify_one(
                submission, finding, artifacts, workspace, executor, generator, report
            )
    finally:
        shutil.rmtree(workspace, ignore_errors=True)

    return report


def _verify_one(
    submission,
    finding,
    artifacts: dict,
    workspace: Path,
    executor,
    generator,
    report: SandboxVerificationReport,
) -> None:
    artifact = artifacts.get(finding.file_path)
    language = _language_for(submission, artifact)
    spec = spec_for_language(language)
    if spec is None:
        report.errored += 1
        report.errors.append(
            f"{finding.file_path}:{finding.line_start}: no sandbox runner for "
            f"language {language!r} (v1 supports python, javascript)"
        )
        return

    source = _source_excerpt(artifact.content if artifact else finding.snippet, finding)
    try:
        harness_code = generator(finding, source, language)
    except HarnessError as exc:
        report.errored += 1
        report.errors.append(f"{finding.file_path}:{finding.line_start}: {exc}")
        logger.warning(
            "harness generation failed for finding %s: %s", finding.pk, exc
        )
        return

    harness_path = workspace / spec.harness_filename
    try:
        harness_path.write_text(harness_code, encoding="utf-8")
        execution = executor.execute(spec, workspace)
    except OSError as exc:  # workspace unavailable — degrade, never crash
        report.errored += 1
        report.errors.append(f"{finding.file_path}:{finding.line_start}: {exc}")
        return

    verdict = _verdict_for(execution)
    SandboxRun.objects.create(
        finding=finding,
        run_type=RunType.EXPLOIT_PROOF,
        language=language,
        image=spec.image,
        test_harness_code=harness_code,
        verdict=verdict,
        exit_code=execution.exit_code,
        stdout_logs=execution.stdout[:MAX_LOG_CHARS],
        stderr_logs=execution.stderr[:MAX_LOG_CHARS],
        error_message=_error_message(execution, spec)[:512],
        duration_ms=max(0, int(execution.duration_ms)),
        oom_killed=execution.oom_killed,
        network_disabled=True,
        memory_limit=spec.memory_limit,
        cpu_limit=spec.cpus,
    )
    report.runs += 1

    if verdict == Verdict.EXPLOIT_CONFIRMED:
        report.confirmed += 1
        finding.confidence = Confidence.VERIFIED
        finding.save(update_fields=["confidence"])
    elif verdict == Verdict.EXPLOIT_FAILED:
        report.failed += 1
    elif verdict == Verdict.TIMEOUT:
        report.timed_out += 1
    else:
        report.errored += 1
        report.errors.append(
            f"{finding.file_path}:{finding.line_start}: {_error_message(execution, spec)}"
        )


def _verdict_for(execution: SandboxExecution) -> str:
    if execution.timed_out:
        return Verdict.TIMEOUT
    if execution.error:
        return Verdict.ERROR
    if execution.oom_killed:
        # Docker reports exit 137 for an OOM kill; it is an isolation event,
        # not a negative proof.
        return Verdict.ERROR
    if execution.exit_code == 0:
        return Verdict.EXPLOIT_CONFIRMED
    return Verdict.EXPLOIT_FAILED


def _error_message(execution: SandboxExecution, spec) -> str:
    if execution.error:
        return execution.error
    if execution.oom_killed:
        return f"container was OOMKilled (memory limit {spec.memory_limit})"
    return ""


def _language_for(submission, artifact) -> str:
    if artifact is not None and artifact.language and artifact.language != "unknown":
        return artifact.language
    return submission.language or ""


def _source_excerpt(content: str, finding) -> str:
    """Source around the finding, with absolute line numbers for the model."""
    lines = (content or "").splitlines()
    if not lines:
        return finding.snippet or ""
    start = max(1, finding.line_start - SOURCE_PADDING_LINES)
    end = min(len(lines), max(finding.line_end, finding.line_start) + SOURCE_PADDING_LINES)
    width = len(str(end))
    return "\n".join(
        f"{number:>{width}} | {lines[number - 1]}"
        for number in range(start, end + 1)
    )


def _materialize(artifacts, workspace: Path) -> None:
    """Write artifacts into the workspace, refusing paths that escape it."""
    root = workspace.resolve()
    for artifact in artifacts:
        target = (workspace / artifact.file_path).resolve()
        if target != root and root not in target.parents:
            logger.warning(
                "refusing to materialize %r outside the sandbox workspace",
                artifact.file_path,
            )
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(artifact.content, encoding="utf-8")
