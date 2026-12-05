"""Views for remediation patching (guide §8, FR-6, FR-7)."""
from __future__ import annotations

import logging
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from django.db import transaction
from rest_framework import permissions, status
from rest_framework.exceptions import NotFound, PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.sandbox.runner import DockerSandboxExecutor
from apps.scorecard.calculators import compute_scorecard
from apps.scorecard.models import Scorecard
from apps.submissions.models import Artifact, Finding, Submission, Symbol
from apps.submissions.parsing import parse_file
from apps.submissions.tasks import run_static_scan

from .generator import generate_patch
from .models import Patch, PatchStatus
from .patches import PatchError, apply_search_replace
from .serializers import PatchSerializer, RemediateRequestSerializer
from .verification import verify_patch

logger = logging.getLogger(__name__)


def _recompute_and_save_scorecard(submission: Submission) -> float | None:
    """Ensure Scorecard is persisted with the latest findings and artifacts after patching."""
    try:
        submission.refresh_from_db()
        res = compute_scorecard(submission)
        Scorecard.objects.update_or_create(
            submission=submission,
            defaults={
                "composite_score": res.composite_score,
                "security_score": res.security.score,
                "maintainability_score": res.maintainability.score,
                "efficiency_score": res.efficiency.score,
                "architecture_score": res.architecture.score,
                "edge_case_score": res.edge_case.score,
                "rubric_summary": res.rubric_summary,
            },
        )
        return res.composite_score
    except Exception:
        logger.warning("Failed to recompute scorecard for submission %s", submission.pk, exc_info=True)
        sc = Scorecard.objects.filter(submission=submission).first()
        return sc.composite_score if sc else None


class RemediateFindingView(APIView):
    """POST /api/findings/:id/remediate — generate a verified search-and-replace patch."""

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request, pk):
        req_ser = RemediateRequestSerializer(data=request.data or {})
        req_ser.is_valid(raise_exception=True)
        should_verify = req_ser.validated_data.get("verify", True)

        try:
            finding = Finding.objects.select_related("submission__user").get(pk=pk)
        except Finding.DoesNotExist:
            raise NotFound("Finding not found")

        # Owner check
        if not request.user.is_staff and finding.submission.user != request.user:
            raise PermissionDenied("You do not have permission to remediate this finding.")

        artifact = Artifact.objects.filter(
            submission=finding.submission, file_path=finding.file_path
        ).first()
        if not artifact:
            return Response(
                {"detail": f"Target source file {finding.file_path} not found in submission."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        language = artifact.language or finding.submission.language

        try:
            gen_patch = generate_patch(finding, artifact.content, language)
        except PatchError as exc:
            return Response(
                {"detail": f"Patch generation error: {exc}", "error_code": exc.code},
                status=status.HTTP_422_UNPROCESSABLE_ENTITY,
            )
        except Exception as exc:
            logger.exception("Failed to generate patch for finding %s", pk)
            return Response(
                {"detail": f"Patch generation failed: {exc}"},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        patch = Patch.objects.create(
            finding=finding,
            target_file=finding.file_path,
            search_block=gen_patch.search_block,
            replace_block=gen_patch.replace_block,
            explanation=gen_patch.explanation,
            status=PatchStatus.GENERATED,
        )

        if should_verify:
            verify_patch(patch)

        patch.refresh_from_db()
        return Response(PatchSerializer(patch).data, status=status.HTTP_201_CREATED)


class FindingPatchesListView(APIView):
    """GET /api/findings/:id/patches — list all patches generated for a finding."""

    permission_classes = [permissions.IsAuthenticated]

    def get(self, request, pk):
        try:
            finding = Finding.objects.select_related("submission__user").get(pk=pk)
        except Finding.DoesNotExist:
            raise NotFound("Finding not found")

        if not request.user.is_staff and finding.submission.user != request.user:
            raise PermissionDenied("You do not have permission to view patches for this finding.")

        patches = finding.patches.all()
        return Response(PatchSerializer(patches, many=True).data, status=status.HTTP_200_OK)


class ApplyPatchView(APIView):
    """POST /api/findings/:id/apply — persist validated patch into submission workspace and re-audit."""

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request, pk):
        try:
            finding = Finding.objects.select_related("submission__user").get(pk=pk)
        except Finding.DoesNotExist:
            raise NotFound("Finding not found")

        if not request.user.is_staff and finding.submission.user != request.user:
            raise PermissionDenied("You do not have permission to apply patches for this finding.")

        patch_id = (request.data or {}).get("patch_id")
        patch_qs = finding.patches.all()
        patch = patch_qs.filter(pk=patch_id).first() if patch_id else patch_qs.first()
        if not patch:
            return Response(
                {"detail": "No generated patch found for this finding."},
                status=status.HTTP_404_NOT_FOUND,
            )

        artifact = Artifact.objects.filter(
            submission=finding.submission, file_path=patch.target_file
        ).first()
        if not artifact:
            return Response(
                {"detail": f"Target artifact {patch.target_file} not found."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        language = artifact.language or finding.submission.language
        try:
            result = apply_search_replace(
                artifact.content,
                patch.search_block,
                patch.replace_block,
                target_language=language,
            )
        except PatchError as exc:
            return Response(
                {"detail": f"Cannot apply patch safely: {exc}", "error_code": exc.code},
                status=status.HTTP_422_UNPROCESSABLE_ENTITY,
            )

        parsed = parse_file(language, result.source)
        artifact.content = result.source
        artifact.size_bytes = len(result.source.encode("utf-8", errors="ignore"))
        artifact.parse_ok = parsed.parse_ok
        artifact.symbol_count = len(parsed.symbols)
        artifact.save(update_fields=["content", "size_bytes", "parse_ok", "symbol_count"])

        artifact.symbols.all().delete()
        artifact.symbols.bulk_create(
            [
                Symbol(
                    artifact=artifact,
                    name=s.name,
                    kind=s.kind,
                    start_line=s.start_line,
                    end_line=s.end_line,
                )
                for s in parsed.symbols
            ]
        )

        # Re-run analysis + deterministic scorecard so updated scores reflect the fix
        run_static_scan.delay(str(finding.submission_id))
        composite_score = _recompute_and_save_scorecard(finding.submission)

        return Response(
            {
                "applied": True,
                "target_file": artifact.file_path,
                "composite_score": composite_score,
                "rescan": True,
            },
            status=status.HTTP_200_OK,
        )


class RemediateAllView(APIView):
    """POST /api/submissions/:id/remediate-all — batch generate & apply AST-safe fixes across all active findings."""

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request, pk):
        try:
            submission = Submission.objects.select_related("user").get(pk=pk)
        except Submission.DoesNotExist:
            raise NotFound("Submission not found")

        if not request.user.is_staff and submission.user != request.user:
            raise PermissionDenied("You do not have permission to remediate this submission.")

        should_verify = bool((request.data or {}).get("verify", True))
        docker_available = False
        if should_verify:
            try:
                docker_available, _ = DockerSandboxExecutor().available()
            except Exception:
                docker_available = False

        # Snapshot composite score before batch repair
        score_before = None
        existing_sc = Scorecard.objects.filter(submission=submission).first()
        if existing_sc:
            score_before = existing_sc.composite_score
        else:
            score_before = compute_scorecard(submission).composite_score

        active_findings = list(
            Finding.objects.filter(submission=submission, dismissed=False).order_by(
                "file_path", "-line_start"
            )
        )
        artifacts_by_path = {
            art.file_path: art for art in Artifact.objects.filter(submission=submission)
        }
        working_sources = {path: art.content for path, art in artifacts_by_path.items()}
        dirty_paths: set[str] = set()
        results: list[dict] = []
        patched_count = 0
        skipped_count = 0

        findings_by_file: dict[str, list[Finding]] = defaultdict(list)
        for finding in active_findings:
            if finding.file_path not in artifacts_by_path:
                skipped_count += 1
                results.append(
                    {
                        "finding_id": str(finding.id),
                        "cwe_id": finding.cwe_id,
                        "file_path": finding.file_path,
                        "status": "skipped",
                        "reason": "Artifact not found",
                    }
                )
            else:
                findings_by_file[finding.file_path].append(finding)

        def _generate_file_patches(path: str, file_findings: list[Finding]):
            art = artifacts_by_path[path]
            language = art.language or submission.language
            source = working_sources[path]
            outcomes = []
            for finding in file_findings:
                try:
                    gen_patch = generate_patch(finding, source, language, max_retries=1)
                    source = gen_patch.patch_result.source
                    outcomes.append((finding, gen_patch, None))
                except Exception as exc:
                    outcomes.append((finding, None, str(exc)))
            return path, source, outcomes

        file_batches: list[tuple[str, str, list]] = []
        if findings_by_file:
            max_workers = min(4, len(findings_by_file))
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                futures = [
                    pool.submit(_generate_file_patches, path, flist)
                    for path, flist in findings_by_file.items()
                ]
                for fut in futures:
                    file_batches.append(fut.result())

        for path, final_source, outcomes in file_batches:
            file_changed = False
            for finding, gen_patch, err in outcomes:
                if err is not None or gen_patch is None:
                    skipped_count += 1
                    results.append(
                        {
                            "finding_id": str(finding.id),
                            "cwe_id": finding.cwe_id,
                            "file_path": finding.file_path,
                            "status": "skipped",
                            "reason": err or "Patch generation failed",
                        }
                    )
                    continue

                patch = Patch.objects.create(
                    finding=finding,
                    target_file=finding.file_path,
                    search_block=gen_patch.search_block,
                    replace_block=gen_patch.replace_block,
                    explanation=gen_patch.explanation,
                    status=PatchStatus.GENERATED,
                )

                if docker_available:
                    verify_patch(patch)
                    patch.refresh_from_db()

                file_changed = True
                patched_count += 1
                results.append(
                    {
                        "finding_id": str(finding.id),
                        "cwe_id": finding.cwe_id,
                        "file_path": finding.file_path,
                        "status": "applied",
                        "patch_id": str(patch.id),
                        "patch_status": patch.status,
                    }
                )
            if file_changed:
                working_sources[path] = final_source
                dirty_paths.add(path)

        if dirty_paths:
            with transaction.atomic():
                for path in dirty_paths:
                    art = artifacts_by_path[path]
                    new_src = working_sources[path]
                    lang = art.language or submission.language
                    parsed = parse_file(lang, new_src)
                    art.content = new_src
                    art.size_bytes = len(new_src.encode("utf-8", errors="ignore"))
                    art.parse_ok = parsed.parse_ok
                    art.symbol_count = len(parsed.symbols)
                    art.save(update_fields=["content", "size_bytes", "parse_ok", "symbol_count"])

                    art.symbols.all().delete()
                    art.symbols.bulk_create(
                        [
                            Symbol(
                                artifact=art,
                                name=s.name,
                                kind=s.kind,
                                start_line=s.start_line,
                                end_line=s.end_line,
                            )
                            for s in parsed.symbols
                        ]
                    )

            run_static_scan.delay(str(submission.pk))

        score_after = _recompute_and_save_scorecard(submission)
        if score_after is None:
            score_after = score_before

        return Response(
            {
                "total_findings": len(active_findings),
                "patched_count": patched_count,
                "skipped_count": skipped_count,
                "files_modified": sorted(dirty_paths),
                "score_before": score_before,
                "score_after": score_after,
                "results": results,
            },
            status=status.HTTP_200_OK,
        )
