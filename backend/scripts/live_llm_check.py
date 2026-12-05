"""Live-LLM verification: real provider key, real HTTP, real pipeline.

Scratch script (not part of the test suite). Exercises the AI reasoning branch and
sandbox harness generation against the configured provider, then prints the full
stage trail, the merged findings, and the generated harness.

Run: cd backend && python scripts/live_llm_check.py
"""
from __future__ import annotations

import os
import sys

import django

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
django.setup()

from apps.ai_reasoning.client import resolve_provider  # noqa: E402
from apps.submissions.ingestion import ingest_snippet  # noqa: E402
from apps.submissions.models import Finding, Submission  # noqa: E402
from apps.submissions.tasks import run_static_scan  # noqa: E402

PY = '''\
import sqlite3


def get_order(conn, order_id):
    """Fetch one order by id."""
    cursor = conn.cursor()
    query = f"SELECT * FROM orders WHERE id = '{order_id}'"
    cursor.execute(query)
    return cursor.fetchall()


def safe_lookup(conn, order_id):
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM orders WHERE id = ?", (order_id,))
    return cursor.fetchall()
'''


def main() -> int:
    config = resolve_provider()
    if config is None:
        print("FAIL: no provider configured")
        return 1
    print(f"provider={config.provider} model={config.model}")

    from django.contrib.auth import get_user_model

    user, _ = get_user_model().objects.get_or_create(
        email="live-check@example.com"
    )
    submission = Submission.objects.create(
        user=user, source_type="snippet", language="python"
    )
    ingest_snippet(submission, PY, "orders.py")

    print("running pipeline (live LLM + static)...")
    result = run_static_scan(str(submission.pk))
    submission.refresh_from_db()

    print(f"\nstatus={submission.status} error={submission.error_message or '-'}")
    print("\nstage trail:")
    for event in submission.events.all():
        print(f"  {event.stage:<20} {event.message}")

    print(f"\nsummary: {result}")

    print("\nfindings:")
    for f in Finding.objects.filter(submission=submission):
        print(
            f"  {f.cwe_id} | {f.severity} | source={f.source} | "
            f"confidence={f.confidence} | tool={f.tool} | "
            f"{f.file_path}:{f.line_start} | symbol={f.enclosing_symbol}"
        )
        print(f"    title: {f.title}")
        if f.exploit_hypothesis:
            print(f"    exploit: {f.exploit_hypothesis}")
        for run in f.sandbox_runs.all():
            print(f"    sandbox: {run.verdict} exit={run.exit_code} {run.duration_ms}ms")
            print(f"    harness ({len(run.harness_code)} chars):")
            for line in run.harness_code.splitlines():
                print(f"      {line}")

    if not submission.events.filter(stage="ai_complete").exists():
        print("\nWARN: AI stage did not complete — inspect ai_skipped above")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
