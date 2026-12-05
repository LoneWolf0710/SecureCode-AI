"""Data model for remediation patches (guide §4.2, §7).

Each patch represents a search-and-replace block intended to remediate a specific
finding. Instead of brittle unified diffs, patches store verbatim search_block
and replace_block strings that are verified by AST parsing and can be validated
inside the sandbox.
"""
import uuid

from django.db import models


class PatchStatus(models.TextChoices):
    GENERATED = "generated", "Generated"
    VERIFIED = "verified", "Verified (Sandbox confirmed neutralized)"
    FAILED = "failed", "Failed"


class Patch(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    finding = models.ForeignKey(
        "submissions.Finding", on_delete=models.CASCADE, related_name="patches"
    )
    target_file = models.CharField(max_length=1024)
    search_block = models.TextField()
    replace_block = models.TextField()
    explanation = models.TextField(blank=True, default="")
    status = models.CharField(
        max_length=16, choices=PatchStatus.choices, default=PatchStatus.GENERATED
    )
    error_message = models.TextField(blank=True, default="")
    # Optional link to the SandboxRun that confirmed PATCH_VERIFIED or failed
    sandbox_run = models.ForeignKey(
        "sandbox.SandboxRun",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="remediation_patches",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"Patch for {self.finding_id} [{self.status}]"
