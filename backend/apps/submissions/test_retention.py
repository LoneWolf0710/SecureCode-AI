"""
Unit & integration tests for Phase 6 Automated Data Retention & Purge Subsystem.
"""
from datetime import timedelta
import io
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase
from django.utils import timezone

from apps.submissions.models import Submission, Artifact, Finding, SubmissionStatus
from apps.scorecard.models import Scorecard
from apps.remediation.models import Patch, PatchStatus
from apps.submissions.retention import purge_expired_submissions

User = get_user_model()


class RetentionPurgeTests(TestCase):
    def setUp(self):
        self.now = timezone.now()
        self.user = User.objects.create_user(email="auditor@example.com", password="password123")

        # 1. Expired submission (45 days old)
        self.expired_sub = Submission.objects.create(
            user=self.user,
            source_type="snippet",
            status=SubmissionStatus.COMPLETED,
            stage="completed",
        )
        # Manually backdate created_at
        Submission.objects.filter(id=self.expired_sub.id).update(
            created_at=self.now - timedelta(days=45)
        )
        self.expired_sub.refresh_from_db()

        self.exp_art = Artifact.objects.create(
            submission=self.expired_sub,
            file_path="old.py",
            content="print('old')",
            language="python",
        )
        self.exp_finding = Finding.objects.create(
            submission=self.expired_sub,
            cwe_id="CWE-89",
            title="Old SQLi",
            file_path="old.py",
            line_start=1,
            line_end=2,
            severity="HIGH",
            source="static",
            confidence="high",
        )
        self.exp_patch = Patch.objects.create(
            finding=self.exp_finding,
            target_file="old.py",
            search_block="print('old')",
            replace_block="print('remediated')",
            status=PatchStatus.VERIFIED,
        )
        self.exp_scorecard = Scorecard.objects.create(
            submission=self.expired_sub,
            composite_score=85.0,
            security_score=80.0,
            maintainability_score=90.0,
            efficiency_score=85.0,
            architecture_score=85.0,
            edge_case_score=85.0,
        )

        # 2. Fresh submission (5 days old)
        self.fresh_sub = Submission.objects.create(
            user=self.user,
            source_type="snippet",
            status=SubmissionStatus.COMPLETED,
            stage="completed",
        )
        Submission.objects.filter(id=self.fresh_sub.id).update(
            created_at=self.now - timedelta(days=5)
        )
        self.fresh_sub.refresh_from_db()

        self.fresh_art = Artifact.objects.create(
            submission=self.fresh_sub,
            file_path="fresh.py",
            content="print('fresh')",
            language="python",
        )

    def test_purge_dry_run_does_not_delete(self):
        res = purge_expired_submissions(retention_days=30, dry_run=True)
        self.assertEqual(res["expired_submissions_count"], 1)
        self.assertEqual(res["deleted_artifacts_count"], 1)
        self.assertEqual(res["deleted_findings_count"], 1)
        self.assertEqual(res["deleted_patches_count"], 1)
        self.assertEqual(res["deleted_scorecards_count"], 1)
        self.assertTrue(res["dry_run"])

        # Assert records still exist in database
        self.assertTrue(Submission.objects.filter(id=self.expired_sub.id).exists())
        self.assertTrue(Artifact.objects.filter(id=self.exp_art.id).exists())
        self.assertTrue(Finding.objects.filter(id=self.exp_finding.id).exists())
        self.assertTrue(Patch.objects.filter(id=self.exp_patch.id).exists())
        self.assertTrue(Scorecard.objects.filter(id=self.exp_scorecard.id).exists())

    def test_purge_executes_cascading_deletion(self):
        res = purge_expired_submissions(retention_days=30, dry_run=False)
        self.assertEqual(res["expired_submissions_count"], 1)
        self.assertEqual(res["deleted_artifacts_count"], 1)
        self.assertEqual(res["deleted_findings_count"], 1)
        self.assertEqual(res["deleted_patches_count"], 1)
        self.assertEqual(res["deleted_scorecards_count"], 1)
        self.assertFalse(res["dry_run"])

        # Expired records must be gone
        self.assertFalse(Submission.objects.filter(id=self.expired_sub.id).exists())
        self.assertFalse(Artifact.objects.filter(id=self.exp_art.id).exists())
        self.assertFalse(Finding.objects.filter(id=self.exp_finding.id).exists())
        self.assertFalse(Patch.objects.filter(id=self.exp_patch.id).exists())
        self.assertFalse(Scorecard.objects.filter(id=self.exp_scorecard.id).exists())

        # Fresh records must remain intact
        self.assertTrue(Submission.objects.filter(id=self.fresh_sub.id).exists())
        self.assertTrue(Artifact.objects.filter(id=self.fresh_art.id).exists())

    def test_invalid_retention_days_rejected(self):
        with self.assertRaises(ValueError):
            purge_expired_submissions(retention_days=0)

    def test_management_command_execution(self):
        out = io.StringIO()
        call_command("purge_expired_data", "--days=30", "--dry-run", stdout=out)
        output = out.getvalue()
        self.assertIn("DATA RETENTION PURGE REPORT", output)
        self.assertIn("Expired Submissions     : 1", output)
        self.assertIn("Dry run completed", output)

    def test_management_command_json_output(self):
        out = io.StringIO()
        call_command("purge_expired_data", "--days=30", "--json", stdout=out)
        output = out.getvalue()
        import json
        data = json.loads(output)
        self.assertEqual(data["expired_submissions_count"], 1)
        self.assertFalse(data["dry_run"])
