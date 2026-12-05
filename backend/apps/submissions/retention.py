"""
SecureCode AI — Phase 6: Automated Data Retention & Purge Subsystem.

Enforces corporate data compliance by auto-purging historical submissions,
raw source artifacts, findings, sandbox logs, remediation patches, and scorecards
that exceed the configured retention window (default: 30 days).
"""
from __future__ import annotations

import logging
import shutil
from datetime import timedelta
from pathlib import Path
from typing import Dict, Any

from django.utils import timezone
from django.conf import settings

from apps.submissions.models import Submission, Artifact, Finding
from apps.sandbox.models import SandboxRun
from apps.remediation.models import Patch
from apps.scorecard.models import Scorecard

logger = logging.getLogger(__name__)

DEFAULT_RETENTION_DAYS = 30


def purge_expired_submissions(retention_days: int = DEFAULT_RETENTION_DAYS, dry_run: bool = False) -> Dict[str, Any]:
    """
    Deletes all submissions and dependent records older than retention_days.

    Returns summary metrics:
      - expired_submissions_count
      - deleted_artifacts_count
      - deleted_findings_count
      - deleted_patches_count
      - deleted_scorecards_count
      - cleaned_workspaces_count
      - cutoff_timestamp
      - dry_run
    """
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1 day.")

    cutoff = timezone.now() - timedelta(days=retention_days)
    expired_submissions_qs = Submission.objects.filter(created_at__lt=cutoff)
    expired_ids = list(expired_submissions_qs.values_list("id", flat=True))

    total_submissions = len(expired_ids)
    if total_submissions == 0:
        return {
            "expired_submissions_count": 0,
            "deleted_artifacts_count": 0,
            "deleted_findings_count": 0,
            "deleted_patches_count": 0,
            "deleted_scorecards_count": 0,
            "cleaned_workspaces_count": 0,
            "cutoff_timestamp": cutoff.isoformat(),
            "dry_run": dry_run,
        }

    # Count child entities before purging
    artifacts_count = Artifact.objects.filter(submission_id__in=expired_ids).count()
    findings_count = Finding.objects.filter(submission_id__in=expired_ids).count()
    patches_count = Patch.objects.filter(finding__submission_id__in=expired_ids).count()
    scorecards_count = Scorecard.objects.filter(submission_id__in=expired_ids).count()

    cleaned_workspaces = 0

    if not dry_run:
        # Clean up any local workspace folders if stored
        for sub_id in expired_ids:
            ws_path = Path(settings.MEDIA_ROOT if hasattr(settings, "MEDIA_ROOT") else "workspace") / str(sub_id)
            if ws_path.exists() and ws_path.is_dir():
                try:
                    shutil.rmtree(ws_path, ignore_errors=True)
                    cleaned_workspaces += 1
                except Exception as exc:
                    logger.warning("Failed to clean workspace directory %s: %s", ws_path, exc)

        # Cascading delete across submissions
        deleted_count, breakdown = expired_submissions_qs.delete()
        logger.info(
            "Purged %d expired submissions (cutoff: %s, dry_run=%s)",
            total_submissions,
            cutoff,
            dry_run,
        )
    else:
        logger.info(
            "[DRY RUN] Identified %d expired submissions for purging (cutoff: %s)",
            total_submissions,
            cutoff,
        )

    return {
        "expired_submissions_count": total_submissions,
        "deleted_artifacts_count": artifacts_count,
        "deleted_findings_count": findings_count,
        "deleted_patches_count": patches_count,
        "deleted_scorecards_count": scorecards_count,
        "cleaned_workspaces_count": cleaned_workspaces,
        "cutoff_timestamp": cutoff.isoformat(),
        "dry_run": dry_run,
    }
