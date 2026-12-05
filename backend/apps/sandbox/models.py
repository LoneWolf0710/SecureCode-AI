"""Sandbox execution records (guide §7 `SandboxRun`).

Every harness execution is persisted, including the ones that timed out or
failed to start, so a finding's evidence chain is fully reconstructable
(guide §1 "Auditability"). The row keeps the isolation settings that were in
force at run time rather than reading current settings, so an old verdict can
still be audited after the knobs change.
"""
import uuid

from django.db import models


class RunType(models.TextChoices):
    EXPLOIT_PROOF = "exploit_proof", "Exploit proof (pre-patch)"
    PATCH_VERIFY = "patch_verify", "Patch verification (post-patch)"


class Verdict(models.TextChoices):
    EXPLOIT_CONFIRMED = "EXPLOIT_CONFIRMED", "Exploit confirmed"
    EXPLOIT_FAILED = "EXPLOIT_FAILED", "Exploit not reproduced"
    PATCH_VERIFIED = "PATCH_VERIFIED", "Patch verified"
    TIMEOUT = "TIMEOUT", "Timed out"
    ERROR = "ERROR", "Execution error"


class SandboxRun(models.Model):
    """One security-test-harness execution inside an isolated container."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    finding = models.ForeignKey(
        "submissions.Finding", on_delete=models.CASCADE, related_name="sandbox_runs"
    )
    run_type = models.CharField(
        max_length=16, choices=RunType.choices, default=RunType.EXPLOIT_PROOF
    )
    language = models.CharField(max_length=16, default="python")
    image = models.CharField(max_length=255, blank=True, default="")
    test_harness_code = models.TextField(blank=True, default="")
    verdict = models.CharField(max_length=24, choices=Verdict.choices)
    exit_code = models.IntegerField(null=True, blank=True)
    stdout_logs = models.TextField(blank=True, default="")
    stderr_logs = models.TextField(blank=True, default="")
    error_message = models.CharField(max_length=512, blank=True, default="")
    duration_ms = models.IntegerField(default=0)
    oom_killed = models.BooleanField(default=False)
    network_disabled = models.BooleanField(default=True)
    memory_limit = models.CharField(max_length=16, blank=True, default="")
    cpu_limit = models.CharField(max_length=16, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["finding", "run_type", "verdict"])]

    def __str__(self) -> str:
        return f"{self.run_type} {self.verdict} for {self.finding_id}"
