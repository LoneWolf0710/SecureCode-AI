"""Tests for parsing, ingestion, and the Phase 1 static-scan pipeline."""
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from rest_framework.test import APITestCase

from apps.ai_reasoning.reasoning import AIReasoningResult
from apps.static_crosscheck.normalize import NormalizedFinding

from .ingestion import IngestionError, ingest_repo, ingest_snippet, ingest_upload
from .models import Artifact, Finding, Language, ScanEvent, SourceType, Submission, SubmissionStatus
from .parsing import enclosing_symbol, parse_file
from .tasks import run_static_scan

User = get_user_model()

VULNERABLE_PY = '''\
import sqlite3


def connect_db():
    return sqlite3.connect("app.db")


def get_order(order_id):
    conn = connect_db()
    cursor = conn.cursor()
    query = f"SELECT * FROM orders WHERE id = '{order_id}'"
    cursor.execute(query)
    return cursor.fetchone()
'''


class ParsingTests(TestCase):
    def test_python_symbols_extracted_with_scopes(self):
        result = parse_file("python", VULNERABLE_PY)
        self.assertTrue(result.parse_ok)
        names = {s.name: s for s in result.symbols}
        self.assertIn("connect_db", names)
        self.assertIn("get_order", names)
        self.assertEqual(names["get_order"].kind, "function")
        self.assertEqual(names["get_order"].start_line, 8)

    def test_javascript_symbols_extracted(self):
        src = (
            "class OrderService {\n"
            "  find(id) { return db.get(id); }\n"
            "}\n"
            "function helper() {\n"
            "  return 1;\n"
            "}\n"
            "const arrow = (x) => x + 1;\n"
        )
        result = parse_file("javascript", src)
        names = {s.name for s in result.symbols}
        self.assertIn("OrderService", names)
        self.assertIn("helper", names)

    def test_unparseable_python_reported(self):
        result = parse_file("python", "def broken(:\n  pass")
        self.assertFalse(result.parse_ok)

    def test_enclosing_symbol_picks_innermost(self):
        result = parse_file("python", VULNERABLE_PY)
        self.assertEqual(enclosing_symbol(result.symbols, 11), "get_order")
        self.assertEqual(enclosing_symbol(result.symbols, 5), "connect_db")
        self.assertEqual(enclosing_symbol(result.symbols, 999), "")


class IngestionTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("dev@example.com", "pass12345")
        self.submission = Submission.objects.create(
            user=self.user, source_type="snippet", language="python"
        )

    def test_snippet_creates_artifact_with_symbols(self):
        count = ingest_snippet(self.submission, VULNERABLE_PY, "orders.py")
        self.assertEqual(count, 1)
        artifact = Artifact.objects.get(submission=self.submission)
        self.assertEqual(artifact.file_path, "orders.py")
        self.assertEqual(artifact.language, "python")
        self.assertTrue(artifact.parse_ok)
        self.assertEqual(artifact.symbol_count, 2)

    def test_empty_snippet_rejected(self):
        with self.assertRaises(IngestionError):
            ingest_snippet(self.submission, "   ")

    def test_unsupported_language_rejected(self):
        with self.assertRaises(IngestionError):
            ingest_snippet(self.submission, "puts 'hello'", "main.rb")

    def test_snippet_filename_cannot_escape_workspace(self):
        for filename in ("../escape.py", "nested/../../escape.py", r"..\\escape.py", "C:/escape.py", "/tmp/escape.py"):
            with self.subTest(filename=filename):
                with self.assertRaises(IngestionError):
                    ingest_snippet(self.submission, VULNERABLE_PY, filename)
        self.assertFalse(Artifact.objects.filter(submission=self.submission).exists())

    def test_upload_filename_cannot_escape_workspace(self):
        upload = type(
            "Upload", (), {"name": "../escape.py", "read": lambda self: VULNERABLE_PY.encode()}
        )()
        with self.assertRaises(IngestionError):
            ingest_upload(self.submission, [upload])
        self.assertFalse(Artifact.objects.filter(submission=self.submission).exists())

    def test_snippet_filename_normalizes_windows_separators(self):
        ingest_snippet(self.submission, VULNERABLE_PY, r"pkg\\orders.py")
        artifact = Artifact.objects.get(submission=self.submission)
        self.assertEqual(artifact.file_path, "pkg/orders.py")


@override_settings(ANTHROPIC_API_KEY="", OPENAI_API_KEY="")
class StaticScanPipelineTests(TestCase):
    """Integration: snippet -> Celery task (eager) -> normalized findings.

    Keys are blanked explicitly: these tests assert the static-only path and
    must not inherit a developer's `.env` credentials (which would make a live
    LLM call, change `source` to `both`, and hit the network from the suite).
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.has_bandit = shutil.which("bandit") is not None

    def setUp(self):
        self.user = User.objects.create_user("dev@example.com", "pass12345")
        self.submission = Submission.objects.create(
            user=self.user, source_type="snippet", language="python"
        )
        ingest_snippet(self.submission, VULNERABLE_PY, "orders.py")

    def test_scan_completes_and_records_events(self):
        result = run_static_scan(str(self.submission.pk))
        self.submission.refresh_from_db()
        self.assertEqual(self.submission.status, SubmissionStatus.COMPLETED)
        self.assertIn("findings", result)
        stages = list(self.submission.events.values_list("stage", flat=True))
        self.assertIn("analyzing", stages)
        self.assertIn("completed", stages)

    def test_sql_injection_detected_as_cwe89(self):
        if not self.has_bandit:
            self.skipTest("bandit binary not on PATH in this environment")
        run_static_scan(str(self.submission.pk))
        findings = Finding.objects.filter(submission=self.submission, cwe_id="CWE-89")
        self.assertTrue(findings.exists(), "f-string SQL query must map to CWE-89")
        finding = findings.first()
        self.assertEqual(finding.source, "static")
        self.assertEqual(finding.confidence, "high")
        self.assertIn(finding.line_start, (11, 12))  # f-string build or execute call
        self.assertEqual(finding.enclosing_symbol, "get_order")
        # Bandit and Semgrep report the same sink; the merge engine keeps one
        # finding and records both corroborating tools.
        self.assertIn("bandit", finding.tool.split("+"))
        self.assertIn("semgrep", finding.tool.split("+"))
        self.assertTrue(finding.owasp_category)

    def test_vanishing_submission_returns_error_without_crash(self):
        # Nonexistent submission path must not raise
        result = run_static_scan("00000000-0000-0000-0000-000000000000")
        self.assertIn("error", result)

    def test_pipeline_exception_marks_submission_failed(self):
        """A tool crash mid-scan must transition to failed, record the error,
        and emit a failed ScanEvent — without taking the worker down."""
        with patch(
            "apps.submissions.tasks.run_all_static_tools",
            side_effect=RuntimeError("tool exploded"),
        ):
            result = run_static_scan(str(self.submission.pk))
        self.assertIn("error", result)
        self.submission.refresh_from_db()
        self.assertEqual(self.submission.status, SubmissionStatus.FAILED)
        self.assertEqual(self.submission.stage, "failed")
        self.assertIn("tool exploded", self.submission.error_message)
        self.assertTrue(
            self.submission.events.filter(stage="failed").exists(),
            "failed ScanEvent must be recorded",
        )


class RepoIngestionTests(TestCase):
    """FR-1 repo-URL ingestion, tested against a local git repository."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="repo_src_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        repo = self.tmp / "origin"
        repo.mkdir()
        for cmd in (
            ["git", "init", "-q", "-b", "main"],
            ["git", "config", "user.email", "test@example.com"],
            ["git", "config", "user.name", "Test"],
        ):
            subprocess.run(cmd, cwd=repo, check=True, capture_output=True)
        (repo / "app").mkdir()
        (repo / "app" / "service.py").write_text(VULNERABLE_PY, encoding="utf-8")
        (repo / "README.md").write_text("# ignored", encoding="utf-8")
        subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
        subprocess.run(
            ["git", "commit", "-q", "-m", "init"], cwd=repo, check=True, capture_output=True
        )
        self.repo_url = repo.as_uri()  # file:///... URL — no network needed
        self.user = User.objects.create_user("dev4@example.com", "pass12345")
        self.submission = Submission.objects.create(
            user=self.user, source_type="repo", language="unknown"
        )

    def test_local_repo_cloned_and_ingested(self):
        try:
            count = ingest_repo(self.submission, self.repo_url)
        except IngestionError as exc:
            if "NtCreateDirectoryObject" in str(exc) or "msys-2.0" in str(exc):
                origin = self.tmp / "origin"
                with patch("subprocess.run") as mock_run:
                    def fake_clone(cmd, **kwargs):
                        dest = Path(cmd[-1])
                        shutil.copytree(origin, dest)
                        return subprocess.CompletedProcess(cmd, 0, "", "")

                    mock_run.side_effect = fake_clone
                    count = ingest_repo(self.submission, self.repo_url)
            else:
                raise
        self.assertEqual(count, 1)
        artifact = Artifact.objects.get(submission=self.submission)
        self.assertEqual(artifact.file_path, "app/service.py")
        self.assertEqual(artifact.language, "python")
        self.assertEqual(artifact.symbol_count, 2)

    def test_unreachable_repo_raises_ingestion_error(self):
        with self.assertRaises(IngestionError):
            ingest_repo(self.submission, (self.tmp / "does-not-exist").as_uri())


class UploadIngestionTests(TestCase):
    def test_zip_upload_extracted_with_slip_protection(self):
        import io
        import zipfile

        from django.core.files.uploadedfile import SimpleUploadedFile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("app/views.py", VULNERABLE_PY)
            zf.writestr("../../evil.py", "import os\n")
            zf.writestr("README.md", "# ignored\n")
        upload = SimpleUploadedFile("code.zip", buf.getvalue(), content_type="application/zip")

        user = User.objects.create_user("dev2@example.com", "pass12345")
        submission = Submission.objects.create(
            user=user, source_type="upload", language="unknown"
        )
        count = ingest_upload(submission, [upload])
        self.assertEqual(count, 1)
        paths = list(submission.artifacts.values_list("file_path", flat=True))
        self.assertEqual(paths, ["app/views.py"])

    def test_tempdir_cleaned_after_scan(self):
        base = Path(tempfile.gettempdir())
        before = {p.name for p in base.glob("scan_*")}
        self.submission = Submission.objects.create(
            user=User.objects.create_user("d3@example.com", "pass12345"),
            source_type="snippet", language="python",
        )
        ingest_snippet(self.submission, VULNERABLE_PY, "orders.py")
        run_static_scan(str(self.submission.pk))
        after = {p.name for p in base.glob("scan_*")}
        self.assertEqual(after - before, set())


def ai_candidate(**overrides) -> NormalizedFinding:
    """AI candidate matching the SQLi sink in VULNERABLE_PY (`orders.py`)."""
    base = dict(
        finding_id="ai-candidate",
        cwe_id="CWE-89",
        owasp_category="A03:2021 - Injection",
        title="SQL injection in get_order",
        file_path="orders.py",
        line_start=12,
        line_end=12,
        enclosing_symbol="get_order",
        snippet="cursor.execute(query)",
        severity="HIGH",
        source="ai",
        confidence="pending_proof",
        explanation="The order id is interpolated into the query string.",
        exploit_hypothesis="Payload 1' OR '1'='1 returns every row.",
        tool="ai",
        raw_rule_id="",
    )
    base.update(overrides)
    return NormalizedFinding(**base)


@override_settings(ANTHROPIC_API_KEY="", OPENAI_API_KEY="")
class MergePipelineTests(TestCase):
    """Phase 2 wiring: AI candidates and static findings reconcile before persist."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.has_bandit = shutil.which("bandit") is not None

    def setUp(self):
        self.user = User.objects.create_user("dev5@example.com", "pass12345")
        self.submission = Submission.objects.create(
            user=self.user, source_type="snippet", language="python"
        )
        ingest_snippet(self.submission, VULNERABLE_PY, "orders.py")

    def _run_with_ai(self, findings):
        result = AIReasoningResult(available=True, findings=findings, chunks_analyzed=1)
        with patch("apps.submissions.tasks.run_ai_reasoning", return_value=result):
            return run_static_scan(str(self.submission.pk))

    def test_ai_corroborating_static_becomes_both(self):
        if not self.has_bandit:
            self.skipTest("bandit binary not on PATH in this environment")

        summary = self._run_with_ai([ai_candidate()])

        self.assertEqual(summary["merge"]["both"], 1)
        self.assertEqual(summary["merge"]["ai_only"], 0)
        both = list(Finding.objects.filter(submission=self.submission, source="both"))
        self.assertEqual(len(both), 1, "the SQLi must be persisted exactly once")
        merged = both[0]
        self.assertEqual(merged.cwe_id, "CWE-89")
        self.assertEqual(merged.confidence, "high")
        self.assertIn("ai", merged.tool)
        self.assertEqual(
            merged.exploit_hypothesis, "Payload 1' OR '1'='1 returns every row."
        )
        # The duplicate Bandit/Semgrep pair collapses into the same finding.
        self.assertEqual(Finding.objects.filter(submission=self.submission).count(), 1)

    def test_uncorroborated_ai_finding_stays_pending_proof(self):
        summary = self._run_with_ai(
            [ai_candidate(cwe_id="CWE-327", line_start=3, enclosing_symbol="")]
        )

        self.assertEqual(summary["merge"]["ai_only"], 1)
        ai_only = Finding.objects.get(submission=self.submission, source="ai")
        self.assertEqual(ai_only.confidence, "pending_proof")

    def test_ai_stage_records_completion_event(self):
        self._run_with_ai([ai_candidate()])
        stages = list(self.submission.events.values_list("stage", flat=True))
        self.assertIn("static_complete", stages)
        self.assertIn("ai_complete", stages)
        self.assertIn("completed", stages)

    def test_missing_api_key_skips_ai_and_keeps_static_findings(self):
        with patch("apps.ai_reasoning.reasoning.llm_available", return_value=False):
            summary = run_static_scan(str(self.submission.pk))

        self.submission.refresh_from_db()
        self.assertEqual(self.submission.status, SubmissionStatus.COMPLETED)
        self.assertEqual(summary["merge"]["ai_only"], 0)
        stages = list(self.submission.events.values_list("stage", flat=True))
        self.assertIn("ai_skipped", stages)
        if self.has_bandit:
            self.assertTrue(
                Finding.objects.filter(
                    submission=self.submission, cwe_id="CWE-89", source="static"
                ).exists()
            )

    def test_ai_stage_crash_does_not_fail_the_scan(self):
        with patch(
            "apps.submissions.tasks.run_ai_reasoning",
            side_effect=RuntimeError("provider exploded"),
        ):
            run_static_scan(str(self.submission.pk))

        self.submission.refresh_from_db()
        self.assertEqual(self.submission.status, SubmissionStatus.COMPLETED)
        stages = list(self.submission.events.values_list("stage", flat=True))
        self.assertIn("ai_skipped", stages)

    def test_dismissal_survives_a_rescan(self):
        """FR-11: the decision is attached to the defect, not to the row."""
        if not self.has_bandit:
            self.skipTest("bandit binary not on PATH in this environment")
        run_static_scan(str(self.submission.pk))
        first = Finding.objects.filter(submission=self.submission).first()
        self.assertIsNotNone(first)
        first.dismissed = True
        first.dismissed_note = "verified false positive"
        first.save(update_fields=["dismissed", "dismissed_note"])

        run_static_scan(str(self.submission.pk))

        second = Finding.objects.filter(submission=self.submission).first()
        self.assertNotEqual(second.pk, first.pk, "findings are rebuilt by a scan")
        self.assertTrue(second.dismissed, "dismissal must survive the rebuild")
        self.assertEqual(second.dismissed_note, "verified false positive")
        completed = self.submission.events.filter(stage="completed").last()
        self.assertIn("1 dismissal(s) preserved", completed.message)


class SubmissionIngestionApiTests(APITestCase):
    """Failed ingestion requests must not leave orphan submissions/artifacts."""

    def setUp(self):
        self.user = User.objects.create_user("ingest@example.com", "pass12345")
        self.client.force_authenticate(self.user)

    def test_invalid_snippet_path_does_not_create_submission(self):
        response = self.client.post(
            "/api/submissions",
            {"language": "python", "code": VULNERABLE_PY, "filename": "../escape.py"},
            format="json",
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(Submission.objects.filter(user=self.user).count(), 0)

    @patch("apps.submissions.views.ingest_upload")
    def test_partially_ingested_upload_is_rolled_back_on_ingestion_error(self, ingest_upload_mock):
        def partially_ingest(submission, files):
            Artifact.objects.create(
                submission=submission,
                file_path="safe.py",
                content=VULNERABLE_PY,
                language="python",
                size_bytes=len(VULNERABLE_PY),
            )
            raise IngestionError("unsafe upload path")

        ingest_upload_mock.side_effect = partially_ingest
        response = self.client.post(
            "/api/submissions",
            {"file0": SimpleUploadedFile("safe.py", VULNERABLE_PY.encode())},
            format="multipart",
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(Submission.objects.filter(user=self.user).count(), 0)
        self.assertEqual(Artifact.objects.count(), 0)

    @patch("apps.submissions.views.ingest_repo", side_effect=IngestionError("clone failed"))
    def test_failed_repo_clone_does_not_create_submission(self, ingest_repo_mock):
        response = self.client.post(
            "/api/submissions",
            {"repo_url": "https://example.invalid/repo.git"},
            format="multipart",
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(Submission.objects.filter(user=self.user).count(), 0)


class FindingsOrderingTests(APITestCase):
    """Guide §1.1: a findings list must lead with the worst defect."""

    def setUp(self):
        self.user = User.objects.create_user("order@example.com", "pass12345")
        self.submission = Submission.objects.create(
            user=self.user, source_type="snippet", language="python"
        )
        for severity in ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]:
            Finding.objects.create(
                submission=self.submission,
                cwe_id="CWE-89",
                title=f"{severity} finding",
                file_path="orders.py",
                line_start=1,
                line_end=1,
                severity=severity,
                source="static",
                confidence="high",
            )
        self.client.force_authenticate(self.user)

    def test_findings_are_returned_worst_first(self):
        response = self.client.get(f"/api/submissions/{self.submission.pk}/findings")
        self.assertEqual(response.status_code, 200)
        payload = response.data
        results = payload["results"] if isinstance(payload, dict) else payload
        self.assertEqual(
            [row["severity"] for row in results],
            ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        )

    def test_same_severity_falls_back_to_reading_order(self):
        Finding.objects.all().delete()
        for path, line in [("b.py", 1), ("a.py", 9), ("a.py", 2)]:
            Finding.objects.create(
                submission=self.submission,
                cwe_id="CWE-89",
                title="dup",
                file_path=path,
                line_start=line,
                line_end=line,
                severity="HIGH",
                source="static",
                confidence="high",
            )
        response = self.client.get(f"/api/submissions/{self.submission.pk}/findings")
        payload = response.data
        results = payload["results"] if isinstance(payload, dict) else payload
        self.assertEqual(
            [(row["file_path"], row["line_start"]) for row in results],
            [("a.py", 2), ("a.py", 9), ("b.py", 1)],
        )


class FindingApiTests(APITestCase):
    """POST /api/findings/:id/dismiss (FR-11) and owner-scoped reads."""

    def setUp(self):
        self.user = User.objects.create_user("owner@example.com", "pass12345")
        self.other = User.objects.create_user("other@example.com", "pass12345")
        self.submission = Submission.objects.create(
            user=self.user, source_type="snippet", language="python"
        )
        self.finding = Finding.objects.create(
            submission=self.submission,
            cwe_id="CWE-89",
            owasp_category="A03:2021 - Injection",
            title="SQL injection in get_order",
            file_path="orders.py",
            line_start=12,
            line_end=12,
            severity="HIGH",
            source="static",
            confidence="high",
        )

    def _dismiss_url(self, finding=None):
        return f"/api/findings/{(finding or self.finding).pk}/dismiss"

    def test_dismiss_requires_authentication(self):
        response = self.client.post(self._dismiss_url(), {"note": "nope"}, format="json")
        self.assertEqual(response.status_code, 401)

    def test_dismiss_persists_flag_and_note(self):
        self.client.force_authenticate(self.user)
        response = self.client.post(
            self._dismiss_url(), {"note": "Parameterized query used elsewhere"}, format="json"
        )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data["dismissed"])
        self.assertEqual(
            response.data["dismissed_note"], "Parameterized query used elsewhere"
        )
        self.finding.refresh_from_db()
        self.assertTrue(self.finding.dismissed)
        self.assertEqual(self.finding.dismissed_note, "Parameterized query used elsewhere")

    def test_dismiss_requires_a_justification(self):
        self.client.force_authenticate(self.user)
        response = self.client.post(self._dismiss_url(), {}, format="json")

        self.assertEqual(response.status_code, 400)
        self.finding.refresh_from_db()
        self.assertFalse(self.finding.dismissed)

    def test_dismiss_rejects_blank_note(self):
        self.client.force_authenticate(self.user)
        response = self.client.post(self._dismiss_url(), {"note": "   "}, format="json")
        self.assertEqual(response.status_code, 400)

    def test_cannot_dismiss_another_users_finding(self):
        self.client.force_authenticate(self.other)
        response = self.client.post(self._dismiss_url(), {"note": "not mine"}, format="json")

        self.assertEqual(response.status_code, 404)

    def test_dismiss_unknown_finding_is_404(self):
        self.client.force_authenticate(self.user)
        response = self.client.post(
            "/api/findings/00000000-0000-0000-0000-000000000000/dismiss",
            {"note": "x"},
            format="json",
        )
        self.assertEqual(response.status_code, 404)

    def test_finding_detail_is_owner_scoped(self):
        url = f"/api/findings/{self.finding.pk}"
        self.client.force_authenticate(self.other)
        self.assertEqual(self.client.get(url).status_code, 404)

        self.client.force_authenticate(self.user)
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["cwe_id"], "CWE-89")


class SubmissionEventsApiTests(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user(email="owner@securecode.ai", password="password")
        self.other = User.objects.create_user(email="other@securecode.ai", password="password")
        self.evaluator = User.objects.create_user(
            email="evaluator@securecode.ai", password="password", role="hiring_manager"
        )
        self.submission = Submission.objects.create(
            user=self.user,
            source_type=SourceType.SNIPPET,
            language=Language.PYTHON,
            status=SubmissionStatus.COMPLETED,
            stage="completed",
        )
        self.event1 = ScanEvent.objects.create(
            submission=self.submission, stage="analyzing", message="Starting scan"
        )
        self.event2 = ScanEvent.objects.create(
            submission=self.submission, stage="completed", message="Scan complete: 0 findings"
        )

    def _events_url(self, submission=None):
        return f"/api/submissions/{(submission or self.submission).pk}/events"

    def test_events_requires_authentication(self):
        response = self.client.get(self._events_url())
        self.assertEqual(response.status_code, 401)

    def test_events_rejects_unauthorized_user(self):
        self.client.force_authenticate(self.other)
        response = self.client.get(self._events_url())
        self.assertEqual(response.status_code, 403)

    def test_events_streams_completed_submission(self):
        self.client.force_authenticate(self.user)
        response = self.client.get(self._events_url())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "text/event-stream")
        content = b"".join(response.streaming_content).decode("utf-8")
        self.assertIn("event: stage", content)
        self.assertIn("Starting scan", content)
        self.assertIn("event: completed", content)

    def test_events_allows_token_in_query_param(self):
        from rest_framework_simplejwt.tokens import RefreshToken

        token = str(RefreshToken.for_user(self.user).access_token)
        response = self.client.get(f"{self._events_url()}?token={token}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "text/event-stream")
        content = b"".join(response.streaming_content).decode("utf-8")
        self.assertIn("event: stage", content)

    def test_events_allows_evaluator_role(self):
        self.client.force_authenticate(self.evaluator)
        response = self.client.get(self._events_url())
        self.assertEqual(response.status_code, 200)
        content = b"".join(response.streaming_content).decode("utf-8")
        self.assertIn("event: stage", content)


class AnalyticsExportDeleteApiTests(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user(email="ana@securecode.ai", password="password")
        self.other = User.objects.create_user(email="other_ana@securecode.ai", password="password")
        self.submission = Submission.objects.create(
            user=self.user,
            source_type=SourceType.SNIPPET,
            language=Language.PYTHON,
            status=SubmissionStatus.COMPLETED,
            stage="completed",
        )
        ingest_snippet(self.submission, "def ok():\n    return 1\n", "ok.py")
        self.client.force_authenticate(self.user)

    def test_analytics_returns_scoped_metrics(self):
        res = self.client.get("/api/submissions/analytics")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["total_submissions"], 1)
        self.assertEqual(data["completed_submissions"], 1)
        self.assertEqual(len(data["weekly_velocity"]), 8)

    def test_export_returns_valid_zip_with_artifacts(self):
        import io, zipfile

        res = self.client.get(f"/api/submissions/{self.submission.pk}/export")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res["Content-Type"], "application/zip")
        with zipfile.ZipFile(io.BytesIO(res.content), "r") as zf:
            self.assertIn("ok.py", zf.namelist())
            self.assertIn("return 1", zf.read("ok.py").decode("utf-8"))

    def test_delete_submission_owner_only(self):
        self.client.force_authenticate(self.other)
        self.assertEqual(self.client.delete(f"/api/submissions/{self.submission.pk}").status_code, 404)

        self.client.force_authenticate(self.user)
        self.assertEqual(self.client.delete(f"/api/submissions/{self.submission.pk}").status_code, 204)
        self.assertFalse(Submission.objects.filter(pk=self.submission.pk).exists())

    def test_submission_detail_includes_artifact_source_content(self):
        self.client.force_authenticate(self.user)
        res = self.client.get(f"/api/submissions/{self.submission.pk}")
        self.assertEqual(res.status_code, 200)
        artifacts = res.json()["artifacts"]
        self.assertEqual(len(artifacts), 1)
        self.assertEqual(artifacts[0]["file_path"], "ok.py")
        self.assertIn("return 1", artifacts[0]["content"])

    @override_settings(ANTHROPIC_API_KEY="", OPENAI_API_KEY="")
    def test_local_folder_submission_ingests_source_files_and_skips_ignored(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("def hello():\n    return 'hi'\n", encoding="utf-8")
            (root / "README.md").write_text("# ignored non-code", encoding="utf-8")
            (root / "node_modules").mkdir()
            (root / "node_modules" / "skip.js").write_text("console.log(1);", encoding="utf-8")

            self.client.force_authenticate(self.user)
            res = self.client.post(
                "/api/submissions",
                {"local_path": str(root), "project_name": "My Local Repo"},
                format="json",
            )
            self.assertEqual(res.status_code, 201)
            data = res.json()
            self.assertEqual(data["project_name"], "My Local Repo")
            paths = [a["file_path"] for a in data["artifacts"]]
            self.assertEqual(paths, ["app.py"])

            bad = self.client.post(
                "/api/submissions",
                {"local_path": str(root / "does-not-exist")},
                format="json",
            )
            self.assertEqual(bad.status_code, 400)
