"""Submission endpoints (guide §8): create via snippet/upload/repo, retrieve,
list findings with filters, fetch single finding evidence chain."""
from __future__ import annotations

import io
import json
import logging
import time
import zipfile
from datetime import timedelta

from django.db.models import Avg, Count
from django.http import HttpResponse, StreamingHttpResponse
from django.utils import timezone
from rest_framework import generics, status
from rest_framework.parsers import FormParser, JSONParser, MultiPartParser
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.permissions import IsAuthenticated

from pathlib import Path

from .ingestion import (
    IngestionError,
    _safe_relative_path,
    ingest_local_folder,
    ingest_repo,
    ingest_snippet,
    ingest_upload,
)
from .models import Finding, Language, SourceType, Submission, SubmissionStatus
from .serializers import (
    FindingDetailSerializer,
    FindingDismissSerializer,
    FindingSerializer,
    LocalFolderSubmissionSerializer,
    RepoSubmissionSerializer,
    SnippetSubmissionSerializer,
    SubmissionDetailSerializer,
    SubmissionSerializer,
)
from .tasks import run_static_scan

logger = logging.getLogger(__name__)


class IsOwnerOrReadOnlyMixin:
    owner_lookup = "user"  # override for nested resources (e.g. "submission__user")

    def _restrict_to_user(self, queryset):
        user = self.request.user
        if user.is_staff:
            return queryset
        return queryset.filter(**{self.owner_lookup: user})


class SubmissionListCreateView(IsOwnerOrReadOnlyMixin, generics.ListCreateAPIView):
    """GET /api/submissions — list own submissions.
    POST /api/submissions — create one of:
      - JSON {language, code, filename?}                      (snippet)
      - multipart 'repo_url'                                  (repo)
      - multipart file(s)                                     (upload: file or .zip)
    """
    permission_classes = [IsAuthenticated]
    parser_classes = [JSONParser, MultiPartParser, FormParser]

    def get_serializer_class(self):
        if self.request.method == "POST" and self.request.content_type == "application/json":
            return SnippetSubmissionSerializer
        return SubmissionSerializer

    def get_queryset(self):
        return self._restrict_to_user(Submission.objects.all())

    def create(self, request, *args, **kwargs):
        content_type = request.content_type or ""
        try:
            if request.data.get("local_path"):
                return self._create_local_folder(request)
            if "multipart/form-data" in content_type:
                if request.data.get("repo_url"):
                    return self._create_repo(request)
                files = [f for k, f in request.FILES.items() if k.startswith("file") or k in {"upload", "archive"}]
                if not files and request.FILES:
                    files = list(request.FILES.values())
                return self._create_upload(request, files)
            return self._create_snippet(request)
        except IngestionError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    # -- variants ---------------------------------------------------------
    def _create_snippet(self, request):
        ser = SnippetSubmissionSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        submission = Submission.objects.create(
            user=request.user,
            source_type=SourceType.SNIPPET,
            language=ser.validated_data["language"],
            project_name=ser.validated_data.get("project_name", "") or "Untitled snippet",
        )
        try:
            count = ingest_snippet(
                submission,
                ser.validated_data["code"],
                ser.validated_data.get("filename") or None,
            )
        except Exception:
            submission.delete()
            raise
        return self._finish(submission, count)

    def _create_repo(self, request):
        ser = RepoSubmissionSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        repo_url = ser.validated_data["repo_url"]
        submission = Submission.objects.create(
            user=request.user,
            source_type=SourceType.REPO,
            language=Language.UNKNOWN,
            repo_url=repo_url,
            project_name=ser.validated_data.get("project_name", "") or repo_url.rstrip("/").rsplit("/", 1)[-1],
        )
        try:
            count = ingest_repo(submission, repo_url)
        except Exception:
            submission.delete()
            raise
        return self._finish(submission, count)

    def _create_local_folder(self, request):
        ser = LocalFolderSubmissionSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        local_path = ser.validated_data["local_path"]
        default_name = Path(local_path).name or "Local Folder"
        submission = Submission.objects.create(
            user=request.user,
            source_type=SourceType.UPLOAD,
            language=Language.UNKNOWN,
            project_name=ser.validated_data.get("project_name", "") or default_name,
        )
        try:
            count = ingest_local_folder(submission, local_path)
        except Exception:
            submission.delete()
            raise
        return self._finish(submission, count)

    def _create_upload(self, request, files):
        if not files:
            return Response({"detail": "No files uploaded."}, status=status.HTTP_400_BAD_REQUEST)
        submission = Submission.objects.create(
            user=request.user,
            source_type=SourceType.UPLOAD,
            language=Language.UNKNOWN,
            project_name=request.data.get("project_name", "") or files[0].name,
        )
        try:
            count = ingest_upload(submission, files)
        except Exception:
            submission.delete()
            raise
        return self._finish(submission, count)

    def _finish(self, submission: Submission, file_count: int):
        # Dominant language across artifacts drives submission-level language.
        langs = list(submission.artifacts.values_list("language", flat=True))
        if langs:
            dominant = max(set(langs), key=langs.count)
            Submission.objects.filter(pk=submission.pk).update(language=dominant)
            submission.language = dominant
        run_static_scan.delay(str(submission.pk))  # Celery task (eager in dev)
        submission.refresh_from_db()
        data = SubmissionDetailSerializer(submission).data
        data["file_count"] = file_count
        return Response(data, status=status.HTTP_201_CREATED)


class SubmissionDetailView(IsOwnerOrReadOnlyMixin, generics.RetrieveDestroyAPIView):
    """GET /api/submissions/:id — metadata + artifacts + stage events.
    DELETE /api/submissions/:id — delete own submission and cascading artifacts.
    """
    permission_classes = [IsAuthenticated]
    serializer_class = SubmissionDetailSerializer
    lookup_field = "pk"

    def get_queryset(self):
        return self._restrict_to_user(Submission.objects.prefetch_related(
            "artifacts__symbols", "events"
        ))


class SubmissionAnalyticsView(IsOwnerOrReadOnlyMixin, APIView):
    """GET /api/submissions/analytics — real telemetry for Dashboard charts & Sandbox Lab."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        from apps.remediation.models import Patch, PatchStatus
        from apps.sandbox.models import SandboxRun
        from apps.sandbox.runner import DockerSandboxExecutor
        from apps.scorecard.models import Scorecard

        subs = self._restrict_to_user(Submission.objects.all())
        sub_ids = list(subs.values_list("id", flat=True))

        try:
            docker_ok, docker_reason = DockerSandboxExecutor().available()
        except Exception as exc:
            docker_ok, docker_reason = False, str(exc)

        total_submissions = len(sub_ids)
        completed_submissions = subs.filter(status=SubmissionStatus.COMPLETED).count()
        avg_score_agg = Scorecard.objects.filter(submission_id__in=sub_ids).aggregate(
            avg=Avg("composite_score")
        )
        avg_composite_score = round(float(avg_score_agg["avg"] or 0.0), 1)

        findings_qs = Finding.objects.filter(submission_id__in=sub_ids)
        total_findings = findings_qs.count()
        verified_patches = Patch.objects.filter(
            finding__submission_id__in=sub_ids, status=PatchStatus.VERIFIED
        ).count()

        # Weekly buckets (last 8 weeks)
        now = timezone.now()
        weekly_velocity = []
        for idx in range(7, -1, -1):
            week_end = now - timedelta(days=idx * 7)
            week_start = week_end - timedelta(days=7)
            opened = findings_qs.filter(created_at__gte=week_start, created_at__lt=week_end).count()
            completed = Patch.objects.filter(
                finding__submission_id__in=sub_ids,
                created_at__gte=week_start,
                created_at__lt=week_end,
            ).count()
            weekly_velocity.append(
                {
                    "week": f"W{8 - idx}",
                    "opened": opened,
                    "completed": completed,
                }
            )

        runs = (
            SandboxRun.objects.filter(finding__submission_id__in=sub_ids)
            .select_related("finding")
            .order_by("-created_at")[:10]
        )
        recent_sandbox_runs = [
            {
                "id": str(r.id),
                "finding_cwe": r.finding.cwe_id,
                "target_file": r.finding.file_path,
                "run_type": r.run_type,
                "verdict": r.verdict,
                "duration_ms": r.duration_ms,
                "stdout_logs": r.stdout_logs,
                "stderr_logs": r.stderr_logs,
                "created_at": r.created_at.isoformat(),
            }
            for r in runs
        ]

        # Per-audit sandbox workflow & execution history (works with or without Docker)
        recent_subs = list(
            subs.prefetch_related("events", "findings__sandbox_runs", "findings__patches", "artifacts")
            .order_by("-created_at")[:15]
        )
        audit_sandbox_history = []
        for sub in recent_subs:
            events = sorted(sub.events.all(), key=lambda e: e.created_at)
            findings = list(sub.findings.all())
            sub_runs = []
            patch_checks = []
            for f in findings:
                for sr in f.sandbox_runs.all():
                    sub_runs.append(
                        {
                            "id": str(sr.id),
                            "finding_cwe": f.cwe_id,
                            "target_file": f.file_path,
                            "run_type": sr.run_type,
                            "verdict": sr.verdict,
                            "duration_ms": sr.duration_ms,
                            "stdout_logs": sr.stdout_logs,
                            "stderr_logs": sr.stderr_logs,
                            "created_at": sr.created_at.isoformat(),
                        }
                    )
                for p in f.patches.all():
                    if p.status in {PatchStatus.VERIFIED, PatchStatus.FAILED} or p.error_message:
                        patch_checks.append(
                            {
                                "id": str(p.id),
                                "finding_cwe": f.cwe_id,
                                "target_file": p.target_file,
                                "status": p.status,
                                "error_message": p.error_message,
                                "created_at": p.created_at.isoformat(),
                            }
                        )

            sandbox_ev = next(
                (ev for ev in reversed(events) if ev.stage in {"sandbox_complete", "sandbox_skipped"}),
                None,
            )
            ai_only_count = sum(1 for f in findings if f.source == "ai")
            verified_count = sum(1 for f in findings if f.confidence == "verified")
            pending_proof_count = sum(1 for f in findings if f.confidence == "pending_proof")

            if sub_runs:
                if any(r["verdict"] in {"EXPLOIT_CONFIRMED", "PATCH_VERIFIED"} for r in sub_runs):
                    outcome = "verified"
                else:
                    outcome = "ran"
            elif sandbox_ev and sandbox_ev.stage == "sandbox_skipped":
                reason_lower = (sandbox_ev.message or "").lower()
                outcome = "not_needed" if "no ai-only findings" in reason_lower else "skipped"
            elif sub.status in {SubmissionStatus.QUEUED, SubmissionStatus.ANALYZING, SubmissionStatus.VERIFYING}:
                outcome = "in_progress"
            else:
                outcome = "not_needed"

            first_artifact = next(iter(sub.artifacts.all()), None)
            display_title = (
                sub.repo_url
                or (first_artifact.file_path if first_artifact else None)
                or f"{sub.language} {sub.source_type}"
            )

            audit_sandbox_history.append(
                {
                    "submission_id": str(sub.id),
                    "title": display_title,
                    "language": sub.language,
                    "source_type": sub.source_type,
                    "status": sub.status,
                    "created_at": sub.created_at.isoformat(),
                    "total_findings": len(findings),
                    "ai_only_count": ai_only_count,
                    "verified_count": verified_count,
                    "pending_proof_count": pending_proof_count,
                    "sandbox_outcome": outcome,
                    "sandbox_summary": sandbox_ev.message if sandbox_ev else f"Current stage: {sub.stage}",
                    "workflow_stages": [
                        {
                            "stage": ev.stage,
                            "message": ev.message,
                            "created_at": ev.created_at.isoformat(),
                        }
                        for ev in events
                    ],
                    "runs": sorted(sub_runs, key=lambda r: r["created_at"], reverse=True),
                    "patch_verifications": sorted(patch_checks, key=lambda p: p["created_at"], reverse=True),
                }
            )

        return Response(
            {
                "total_submissions": total_submissions,
                "completed_submissions": completed_submissions,
                "avg_composite_score": avg_composite_score,
                "total_findings": total_findings,
                "verified_patches": verified_patches,
                "weekly_velocity": weekly_velocity,
                "recent_sandbox_runs": recent_sandbox_runs,
                "sandbox_status": {
                    "available": docker_ok,
                    "reason": docker_reason,
                },
                "audit_sandbox_history": audit_sandbox_history,
            },
            status=status.HTTP_200_OK,
        )


class SubmissionExportView(IsOwnerOrReadOnlyMixin, APIView):
    """GET /api/submissions/:id/export — download current workspace artifacts as a ZIP archive."""

    permission_classes = [IsAuthenticated]

    def get(self, request, pk):
        subs = self._restrict_to_user(Submission.objects.prefetch_related("artifacts"))
        try:
            submission = subs.get(pk=pk)
        except Submission.DoesNotExist:
            return Response({"detail": "Submission not found."}, status=status.HTTP_404_NOT_FOUND)

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for artifact in submission.artifacts.all():
                try:
                    safe_name = _safe_relative_path(artifact.file_path)
                except IngestionError:
                    continue
                zf.writestr(safe_name, artifact.content or "")

        buf.seek(0)
        resp = HttpResponse(buf.read(), content_type="application/zip")
        resp["Content-Disposition"] = f'attachment; filename="securecode-{str(submission.id)[:8]}.zip"'
        return resp


class SubmissionFindingsView(IsOwnerOrReadOnlyMixin, generics.ListAPIView):
    """GET /api/submissions/:id/findings — filterable by source/confidence/severity."""
    permission_classes = [IsAuthenticated]
    serializer_class = FindingSerializer
    owner_lookup = "submission__user"

    def get_queryset(self):
        qs = Finding.objects.filter(submission_id=self.kwargs["pk"])
        qs = self._restrict_to_user(qs)
        for param in ("source", "confidence", "severity"):
            value = self.request.query_params.get(param)
            if value:
                qs = qs.filter(**{param: value})
        return qs


class FindingDetailView(IsOwnerOrReadOnlyMixin, generics.RetrieveAPIView):
    """GET /api/findings/:id — single finding with the full evidence chain.

    Includes every sandbox attempt (harness source, verdict, raw stdout/stderr)
    so a `verified` badge is reconstructable from the API alone.
    """
    permission_classes = [IsAuthenticated]
    serializer_class = FindingDetailSerializer
    owner_lookup = "submission__user"

    def get_queryset(self):
        return self._restrict_to_user(Finding.objects.prefetch_related("sandbox_runs"))


class FindingDismissView(IsOwnerOrReadOnlyMixin, generics.GenericAPIView):
    """POST /api/findings/:id/dismiss — mark a false positive (FR-11).

    Body: {"note": "why this is not a real defect"}. The justification is
    persisted alongside the decision so a dismissal stays auditable, and the
    finding is excluded from scoring (Phase 4 reads `dismissed`).
    """
    permission_classes = [IsAuthenticated]
    serializer_class = FindingDismissSerializer
    owner_lookup = "submission__user"

    def get_queryset(self):
        return self._restrict_to_user(Finding.objects.all())

    def post(self, request, pk):
        finding = self.get_object()
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        finding.dismissed = True
        finding.dismissed_note = serializer.validated_data["note"]
        finding.save(update_fields=["dismissed", "dismissed_note"])
        return Response(FindingSerializer(finding).data, status=status.HTTP_200_OK)


class SubmissionEventsView(APIView):
    """GET /api/submissions/:id/events — Server-Sent Events (SSE) stream of pipeline stages (FR-9).

    Streams ScanEvent stage transitions (queued -> analyzing -> static_complete ->
    ai_complete -> verifying -> completed/failed).
    Supports Authorization header or query param ?token=<jwt> for browser EventSource.
    """
    authentication_classes = []
    permission_classes = []

    def get_user(self, request):
        if request.user and request.user.is_authenticated:
            return request.user
        token = request.query_params.get("token")
        auth_header = request.headers.get("Authorization", "")
        if not token and auth_header.startswith("Bearer "):
            token = auth_header.split(" ", 1)[1].strip()
        if not token:
            return None
        try:
            from rest_framework_simplejwt.tokens import AccessToken
            from django.contrib.auth import get_user_model

            validated = AccessToken(token)
            user_id = validated["user_id"]
            return get_user_model().objects.get(pk=user_id)
        except Exception:
            return None

    def get(self, request, pk):
        user = self.get_user(request)
        if not user or not user.is_active:
            return Response(
                {"detail": "Authentication credentials were not provided or are invalid."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        try:
            submission = Submission.objects.get(pk=pk)
        except Submission.DoesNotExist:
            return Response({"detail": "Submission not found."}, status=status.HTTP_404_NOT_FOUND)

        if not (user.is_staff or user.is_evaluator or submission.user == user):
            return Response(
                {"detail": "You do not have permission to access these events."},
                status=status.HTTP_403_FORBIDDEN,
            )

        def event_stream():
            seen_event_ids = set()
            max_seconds = 60
            start_time = time.monotonic()

            while True:
                submission.refresh_from_db()
                events = list(submission.events.order_by("created_at"))

                for ev in events:
                    if ev.id not in seen_event_ids:
                        seen_event_ids.add(ev.id)
                        payload = {
                            "id": str(ev.id),
                            "stage": ev.stage,
                            "message": ev.message,
                            "created_at": ev.created_at.isoformat(),
                        }
                        yield f"event: stage\ndata: {json.dumps(payload)}\n\n"

                if submission.status in (SubmissionStatus.COMPLETED, SubmissionStatus.FAILED):
                    terminal_payload = {
                        "status": submission.status,
                        "stage": submission.stage,
                        "error_message": submission.error_message,
                    }
                    yield f"event: {submission.status}\ndata: {json.dumps(terminal_payload)}\n\n"
                    break

                if time.monotonic() - start_time > max_seconds:
                    yield f"event: timeout\ndata: {json.dumps({'message': 'Event stream max duration reached'})}\n\n"
                    break

                time.sleep(0.5)

        response = StreamingHttpResponse(event_stream(), content_type="text/event-stream")
        response["Cache-Control"] = "no-cache"
        response["X-Accel-Buffering"] = "no"
        return response
