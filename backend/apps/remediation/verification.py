"""Post-patch sandbox verification (guide §2.4, FR-7).

Flow:
1. Apply the search-and-replace patch to the target source artifact.
2. Materialize the patched submission workspace.
3. Re-run the security test harness inside the isolated Docker sandbox (with
   run_type="patch_verify").
4. A neutralized vulnerability causes the exploit harness to FAIL (exit code != 0),
   yielding verdict PATCH_VERIFIED and updating Patch.status to "verified".
   If the harness still passes (exit code 0), the exploit is still viable and
   the patch fails verification.
"""
from __future__ import annotations

import logging
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from apps.sandbox.harness import HarnessError, generate_harness
from apps.sandbox.models import RunType, SandboxRun, Verdict
from apps.sandbox.runner import (
    DockerSandboxExecutor,
    SandboxExecution,
    SandboxUnavailable,
    spec_for_language,
)
from apps.submissions.models import Artifact

from .models import Patch, PatchStatus
from .patches import PatchError, apply_search_replace

logger = logging.getLogger(__name__)

MAX_LOG_CHARS = 20_000


@dataclass
class PatchVerificationResult:
    patch_id: str
    verified: bool
    verdict: str
    exit_code: int | None
    duration_ms: int
    error: str = ""
    sandbox_run_id: str | None = None


def verify_patch(
    patch: Patch,
    executor=None,
    generator=None,
) -> PatchVerificationResult:
    """Verify that a patch neutralizes the vulnerability in the sandbox."""
    finding = patch.finding
    submission = finding.submission
    executor = executor or DockerSandboxExecutor()
    generator = generator or generate_harness

    try:
        available, reason = executor.available()
    except Exception as exc:
        available, reason = False, str(exc)

    if not available:
        logger.info("Sandbox verification unavailable for patch %s: %s", patch.id, reason)
        patch.status = PatchStatus.FAILED
        patch.error_message = f"Sandbox unavailable: {reason}"
        patch.save(update_fields=["status", "error_message"])
        return PatchVerificationResult(
            patch_id=str(patch.id),
            verified=False,
            verdict=Verdict.ERROR,
            exit_code=None,
            duration_ms=0,
            error=reason,
        )

    # Locate target artifact
    artifact = Artifact.objects.filter(
        submission=submission, file_path=patch.target_file
    ).first()
    if artifact is None:
        msg = f"Target artifact {patch.target_file} not found"
        patch.status = PatchStatus.FAILED
        patch.error_message = msg
        patch.save(update_fields=["status", "error_message"])
        return PatchVerificationResult(
            patch_id=str(patch.id),
            verified=False,
            verdict=Verdict.ERROR,
            exit_code=None,
            duration_ms=0,
            error=msg,
        )

    language = artifact.language or submission.language
    spec = spec_for_language(language)
    if spec is None:
        msg = f"No sandbox runner for language {language!r}"
        patch.status = PatchStatus.FAILED
        patch.error_message = msg
        patch.save(update_fields=["status", "error_message"])
        return PatchVerificationResult(
            patch_id=str(patch.id),
            verified=False,
            verdict=Verdict.ERROR,
            exit_code=None,
            duration_ms=0,
            error=msg,
        )

    # Apply patch to source in-memory
    try:
        patch_result = apply_search_replace(
            artifact.content,
            patch.search_block,
            patch.replace_block,
            target_language=language,
        )
        patched_content = patch_result.source
    except PatchError as exc:
        patch.status = PatchStatus.FAILED
        patch.error_message = f"Cannot apply patch: {exc}"
        patch.save(update_fields=["status", "error_message"])
        return PatchVerificationResult(
            patch_id=str(patch.id),
            verified=False,
            verdict=Verdict.ERROR,
            exit_code=None,
            duration_ms=0,
            error=str(exc),
        )

    # Retrieve existing harness from prior run or generate one
    harness_code = ""
    prior_run = (
        finding.sandbox_runs.filter(run_type=RunType.EXPLOIT_PROOF)
        .exclude(test_harness_code="")
        .first()
    )
    if prior_run and prior_run.test_harness_code:
        harness_code = prior_run.test_harness_code
    else:
        try:
            harness_code = generator(finding, artifact.content, language)
        except (HarnessError, Exception) as exc:
            msg = f"Could not obtain security test harness: {exc}"
            patch.status = PatchStatus.FAILED
            patch.error_message = msg
            patch.save(update_fields=["status", "error_message"])
            return PatchVerificationResult(
                patch_id=str(patch.id),
                verified=False,
                verdict=Verdict.ERROR,
                exit_code=None,
                duration_ms=0,
                error=msg,
            )

    # Materialize workspace with the patched artifact
    workspace = Path(tempfile.mkdtemp(prefix=f"remediate_{patch.id}_"))
    try:
        root = workspace.resolve()
        for art in submission.artifacts.all():
            content = patched_content if art.file_path == patch.target_file else art.content
            target_path = (root / art.file_path).resolve()
            if root not in target_path.parents and target_path != root:
                continue
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_text(content, encoding="utf-8")

        harness_path = workspace / spec.harness_filename
        harness_path.write_text(harness_code, encoding="utf-8")

        execution = executor.execute(spec, workspace)
    except Exception as exc:
        msg = f"Sandbox execution crashed: {exc}"
        logger.exception("Patch sandbox execution crashed")
        patch.status = PatchStatus.FAILED
        patch.error_message = msg
        patch.save(update_fields=["status", "error_message"])
        return PatchVerificationResult(
            patch_id=str(patch.id),
            verified=False,
            verdict=Verdict.ERROR,
            exit_code=None,
            duration_ms=0,
            error=msg,
        )
    finally:
        shutil.rmtree(workspace, ignore_errors=True)

    # Determine verdict:
    # A neutralized flaw causes the exploit harness assertion to FAIL (exit != 0).
    # If the harness still succeeds (exit == 0), the exploit is still present.
    if execution.timed_out:
        verdict = Verdict.TIMEOUT
        verified = False
    elif execution.error or execution.oom_killed:
        verdict = Verdict.ERROR
        verified = False
    elif execution.exit_code == 0:
        # Exploit still worked!
        verdict = Verdict.EXPLOIT_CONFIRMED
        verified = False
    else:
        # Exploit neutralized!
        verdict = Verdict.PATCH_VERIFIED
        verified = True

    sandbox_run = SandboxRun.objects.create(
        finding=finding,
        run_type=RunType.PATCH_VERIFY,
        language=language,
        image=spec.image,
        test_harness_code=harness_code,
        verdict=verdict,
        exit_code=execution.exit_code,
        stdout_logs=execution.stdout[:MAX_LOG_CHARS],
        stderr_logs=execution.stderr[:MAX_LOG_CHARS],
        error_message=execution.error[:512],
        duration_ms=max(0, int(execution.duration_ms)),
        oom_killed=execution.oom_killed,
        network_disabled=True,
        memory_limit=spec.memory_limit,
        cpu_limit=spec.cpus,
    )

    patch.status = PatchStatus.VERIFIED if verified else PatchStatus.FAILED
    patch.sandbox_run = sandbox_run
    if not verified:
        patch.error_message = f"Harness verdict: {verdict}"
    else:
        patch.error_message = ""
    patch.save(update_fields=["status", "sandbox_run", "error_message"])

    return PatchVerificationResult(
        patch_id=str(patch.id),
        verified=verified,
        verdict=verdict,
        exit_code=execution.exit_code,
        duration_ms=execution.duration_ms,
        error=patch.error_message,
        sandbox_run_id=str(sandbox_run.id),
    )
