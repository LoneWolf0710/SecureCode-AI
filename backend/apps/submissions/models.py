"""Data model for submissions, stored artifacts, findings, and scan events.

Field lists follow guide §7 (Database Schema). Finding lives here so every
analysis app (static_crosscheck, ai_reasoning, merge_engine, sandbox,
remediation) can reference it without circular imports.
"""
import uuid

from django.conf import settings
from django.db import models
from django.db.models import Case, IntegerField, Value, When


class SourceType(models.TextChoices):
    SNIPPET = "snippet", "Snippet"
    UPLOAD = "upload", "Upload"
    REPO = "repo", "Repository URL"


class Language(models.TextChoices):
    PYTHON = "python", "Python"
    JAVASCRIPT = "javascript", "JavaScript"
    TYPESCRIPT = "typescript", "TypeScript"
    JAVA = "java", "Java"
    GO = "go", "Go"
    C = "c", "C"
    CPP = "cpp", "C++"
    RUST = "rust", "Rust"
    UNKNOWN = "unknown", "Unknown"


class SubmissionStatus(models.TextChoices):
    QUEUED = "queued", "Queued"
    ANALYZING = "analyzing", "Analyzing"
    VERIFYING = "verifying", "Verifying"
    COMPLETED = "completed", "Completed"
    FAILED = "failed", "Failed"


class Severity(models.TextChoices):
    CRITICAL = "CRITICAL", "Critical"
    HIGH = "HIGH", "High"
    MEDIUM = "MEDIUM", "Medium"
    LOW = "LOW", "Low"
    INFO = "INFO", "Info"


class FindingSource(models.TextChoices):
    AI = "ai", "AI"
    STATIC = "static", "Static"
    BOTH = "both", "Both"


class Confidence(models.TextChoices):
    HIGH = "high", "High"
    PENDING_PROOF = "pending_proof", "Pending Proof"
    VERIFIED = "verified", "Verified"
    LOW = "low", "Low"


class Submission(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="submissions"
    )
    source_type = models.CharField(max_length=16, choices=SourceType.choices)
    language = models.CharField(max_length=16, choices=Language.choices, default=Language.UNKNOWN)
    status = models.CharField(
        max_length=16, choices=SubmissionStatus.choices, default=SubmissionStatus.QUEUED
    )
    project_name = models.CharField(max_length=255, blank=True)
    repo_url = models.URLField(blank=True)
    # Free-form pipeline stage log; the SSE endpoint (Phase 5) replays this.
    stage = models.CharField(max_length=64, default="queued")
    error_message = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.id} [{self.source_type}/{self.language}] {self.status}"


class Artifact(models.Model):
    """One source file captured from the submission (snippet, upload, or clone)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    submission = models.ForeignKey(
        Submission, on_delete=models.CASCADE, related_name="artifacts"
    )
    file_path = models.CharField(max_length=1024)  # repo-relative path
    content = models.TextField()
    language = models.CharField(max_length=16, choices=Language.choices, default=Language.UNKNOWN)
    size_bytes = models.IntegerField(default=0)
    parse_ok = models.BooleanField(default=True)  # tree-sitter/AST parse success
    symbol_count = models.IntegerField(default=0)

    class Meta:
        unique_together = [("submission", "file_path")]
        ordering = ["file_path"]

    def __str__(self) -> str:
        return f"{self.submission_id}:{self.file_path}"


class Symbol(models.Model):
    """Extracted AST symbol (function/class/method) with line scope — guide FR-2."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    artifact = models.ForeignKey(Artifact, on_delete=models.CASCADE, related_name="symbols")
    name = models.CharField(max_length=512)
    kind = models.CharField(max_length=32)  # function | class | method
    start_line = models.IntegerField()
    end_line = models.IntegerField()

    class Meta:
        ordering = ["start_line"]

    def __str__(self) -> str:
        return f"{self.kind} {self.name} ({self.start_line}-{self.end_line})"


# `severity` is stored as text, so ordering on the raw column sorts
# alphabetically (CRITICAL would land last). Rank it explicitly instead.
SEVERITY_ORDER_CASE = Case(
    *[
        When(severity=value, then=Value(rank))
        for rank, value in enumerate(Severity.values)
    ],
    default=Value(len(Severity.values)),
    output_field=IntegerField(),
)


class Finding(models.Model):
    """NormalizedFinding (guide §2.1) persisted."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    submission = models.ForeignKey(
        Submission, on_delete=models.CASCADE, related_name="findings"
    )
    cwe_id = models.CharField(max_length=16)  # e.g. "CWE-89"
    owasp_category = models.CharField(max_length=64, blank=True, default="")
    title = models.CharField(max_length=255)
    file_path = models.CharField(max_length=1024)
    line_start = models.PositiveIntegerField()
    line_end = models.PositiveIntegerField()
    enclosing_symbol = models.CharField(max_length=512, blank=True, default="")
    snippet = models.TextField(blank=True, default="")
    severity = models.CharField(max_length=8, choices=Severity.choices)
    source = models.CharField(max_length=8, choices=FindingSource.choices)
    confidence = models.CharField(max_length=16, choices=Confidence.choices)
    explanation = models.TextField(blank=True, default="")
    exploit_hypothesis = models.TextField(blank=True, default="")
    # Raw rule ID from the emitting tool (Bandit B608, semgrep rule id, ...)
    raw_rule_id = models.CharField(max_length=255, blank=True, default="")
    tool = models.CharField(max_length=32, blank=True, default="")  # bandit|semgrep|ai|...
    dismissed = models.BooleanField(default=False)
    dismissed_note = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        # Worst first (CRITICAL -> INFO), then reading order.
        ordering = [SEVERITY_ORDER_CASE, "file_path", "line_start"]
        indexes = [
            models.Index(fields=["submission", "source"]),
            models.Index(fields=["cwe_id"]),
        ]

    def __str__(self) -> str:
        return f"[{self.cwe_id}] {self.title} @{self.file_path}:{self.line_start}"

    @property
    def fingerprint(self) -> tuple[str, str, int]:
        """Stable identity of a defect across re-scans (FR-11).

        Findings are rebuilt on every scan, so a false-positive decision is
        re-attached by (file, CWE, line) rather than by row identity.
        """
        return (self.file_path, self.cwe_id, self.line_start)


class ScanEvent(models.Model):
    """Stage transition log — replayed by the SSE endpoint (Phase 5, FR-9)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    submission = models.ForeignKey(
        Submission, on_delete=models.CASCADE, related_name="events"
    )
    stage = models.CharField(max_length=64)
    message = models.CharField(max_length=512, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]

    def __str__(self) -> str:
        return f"{self.submission_id}:{self.stage}"
