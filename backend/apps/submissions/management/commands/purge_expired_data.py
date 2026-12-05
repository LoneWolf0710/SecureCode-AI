"""
Django Management Command: purge_expired_data.

Usage:
  python manage.py purge_expired_data [--days=30] [--dry-run]
"""
import json
from django.core.management.base import BaseCommand
from apps.submissions.retention import purge_expired_submissions, DEFAULT_RETENTION_DAYS


class Command(BaseCommand):
    help = "Purges historical submissions and artifacts exceeding retention window (Phase 6)."

    def add_arguments(self, parser):
        parser.add_argument(
            "--days",
            type=int,
            default=DEFAULT_RETENTION_DAYS,
            help=f"Retention window in days (default: {DEFAULT_RETENTION_DAYS})",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            default=False,
            help="Simulate the purge without deleting any database records or files.",
        )
        parser.add_argument(
            "--json",
            action="store_true",
            default=False,
            help="Output purge metrics in structured JSON format.",
        )

    def handle(self, *args, **options):
        days = options["days"]
        dry_run = options["dry_run"]
        as_json = options["json"]

        result = purge_expired_submissions(retention_days=days, dry_run=dry_run)

        if as_json:
            self.stdout.write(json.dumps(result, indent=2))
            return

        prefix = "[DRY RUN] " if dry_run else ""
        self.stdout.write("=" * 60)
        self.stdout.write(f"  {prefix}DATA RETENTION PURGE REPORT (WINDOW: {days} DAYS)")
        self.stdout.write("=" * 60)
        self.stdout.write(f"Cutoff Timestamp        : {result['cutoff_timestamp']}")
        self.stdout.write(f"Expired Submissions     : {result['expired_submissions_count']}")
        self.stdout.write(f"Associated Artifacts    : {result['deleted_artifacts_count']}")
        self.stdout.write(f"Associated Findings     : {result['deleted_findings_count']}")
        self.stdout.write(f"Associated Patches      : {result['deleted_patches_count']}")
        self.stdout.write(f"Associated Scorecards   : {result['deleted_scorecards_count']}")
        self.stdout.write(f"Cleaned Workspace Dirs  : {result['cleaned_workspaces_count']}")
        self.stdout.write("=" * 60)
        if dry_run:
            self.stdout.write(self.style.WARNING("Dry run completed: No database records were modified."))
        else:
            self.stdout.write(self.style.SUCCESS("Retention purge completed successfully."))
