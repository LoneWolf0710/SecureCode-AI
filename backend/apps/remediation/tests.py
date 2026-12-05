"""Comprehensive unit and API tests for the Phase 4 remediation subsystem."""
import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings
from rest_framework.test import APITestCase

from apps.sandbox.models import RunType, SandboxRun, Verdict
from apps.sandbox.runner import SandboxExecution, SandboxSpec
from apps.submissions.models import Artifact, Finding, Submission, SubmissionStatus

from .generator import GeneratedPatch, generate_patch
from .models import Patch, PatchStatus
from .patches import PatchError, apply_search_replace
from .verification import PatchVerificationResult, verify_patch

User = get_user_model()


class ApplySearchReplaceTests(SimpleTestCase):
    SOURCE = "def query(user_id):\n    return f\"SELECT {user_id}\"\n"

    def test_replaces_one_verbatim_block_and_preserves_surrounding_source(self):
        result = apply_search_replace(
            self.SOURCE,
            '    return f"SELECT {user_id}"',
            '    return "SELECT ?", (user_id,)',
        )

        self.assertEqual(
            result.source,
            'def query(user_id):\n    return "SELECT ?", (user_id,)\n',
        )
        self.assertEqual(result.target_language, "python")
        self.assertEqual(result.replacements, 1)

    def test_rejects_empty_search_block(self):
        with self.assertRaises(PatchError) as ctx:
            apply_search_replace(self.SOURCE, "", "pass")
        self.assertEqual(ctx.exception.code, "empty_search_block")

    def test_rejects_missing_search_block(self):
        with self.assertRaises(PatchError) as ctx:
            apply_search_replace(self.SOURCE, "not present", "pass")
        self.assertEqual(ctx.exception.code, "search_block_not_found")

    def test_rejects_multiple_matches_without_changing_source(self):
        source = "value = 1\nvalue = 1\n"
        with self.assertRaises(PatchError) as ctx:
            apply_search_replace(source, "value = 1", "value = 2")
        self.assertEqual(ctx.exception.code, "search_block_ambiguous")
        self.assertEqual(source, "value = 1\nvalue = 1\n")

    def test_rejects_broken_python_syntax(self):
        with self.assertRaises(PatchError) as ctx:
            apply_search_replace("value = 1\n", "value = 1", "def broken(:")
        self.assertEqual(ctx.exception.code, "invalid_patched_syntax")
        self.assertIn("line 1", str(ctx.exception))

    def test_rejects_unsupported_languages_until_validators_exist(self):
        with self.assertRaises(PatchError) as ctx:
            apply_search_replace("const a = 1;", "const a = 1;", "const a = 2;", "rust")
        self.assertEqual(ctx.exception.code, "unsupported_language")

    def test_rejects_python_source_that_is_already_invalid_after_patch(self):
        with self.assertRaises(PatchError) as ctx:
            apply_search_replace("def already_broken(:\n    pass\n", "pass", "return")
        self.assertEqual(ctx.exception.code, "invalid_patched_syntax")

    def test_validates_javascript_patch_syntax_success(self):
        js_source = "function getUser(id) {\n  const q = 'SELECT * FROM users WHERE id=' + id;\n  return db.query(q);\n}"
        result = apply_search_replace(
            js_source,
            "  const q = 'SELECT * FROM users WHERE id=' + id;\n  return db.query(q);",
            "  const q = 'SELECT * FROM users WHERE id=?';\n  return db.query(q, [id]);",
            target_language="javascript",
        )
        self.assertEqual(result.target_language, "javascript")
        self.assertIn("db.query(q, [id])", result.source)

    def test_rejects_broken_javascript_syntax(self):
        js_source = "function test() { return 1; }"
        with self.assertRaises(PatchError) as ctx:
            apply_search_replace(
                js_source,
                "return 1;",
                "return 1; {",
                target_language="javascript",
            )
        self.assertEqual(ctx.exception.code, "invalid_patched_syntax")

    def test_validates_typescript_patch_syntax(self):
        ts_source = "function greet(name: string): string {\n  return 'hello ' + name;\n}"
        result = apply_search_replace(
            ts_source,
            "return 'hello ' + name;",
            "return `hello ${name}`;",
            target_language="typescript",
        )
        self.assertEqual(result.target_language, "typescript")
        self.assertIn("`hello ${name}`", result.source)

    def test_rejects_broken_typescript_syntax(self):
        ts_source = "function greet(name: string): string {\n  return 'hello ' + name;\n}"
        with self.assertRaises(PatchError) as ctx:
            apply_search_replace(
                ts_source,
                "return 'hello ' + name;",
                "return ('hello ' + name;",
                target_language="typescript",
            )
        self.assertEqual(ctx.exception.code, "invalid_patched_syntax")


class MockFinding:
    def __init__(self, **kw):
        self.cwe_id = kw.get("cwe_id", "CWE-89")
        self.title = kw.get("title", "SQL Injection")
        self.file_path = kw.get("file_path", "orders.py")
        self.line_start = kw.get("line_start", 6)
        self.line_end = kw.get("line_end", 8)
        self.enclosing_symbol = kw.get("enclosing_symbol", "get_order")
        self.explanation = kw.get("explanation", "Unescaped user input")
        self.exploit_hypothesis = kw.get("exploit_hypothesis", "Payload 1' OR '1'='1")


class PatchGeneratorTests(SimpleTestCase):
    SOURCE = """\
def get_order(conn, order_id):
    cursor = conn.cursor()
    query = f"SELECT * FROM orders WHERE id = '{order_id}'"
    cursor.execute(query)
    return cursor.fetchall()
"""

    @override_settings(ANTHROPIC_API_KEY="", OPENAI_API_KEY="")
    def test_generate_patch_raises_when_no_llm_key(self):
        finding = MockFinding()
        with self.assertRaises(PatchError):
            generate_patch(finding, self.SOURCE, "python")

    @override_settings(ANTHROPIC_API_KEY="test-key")
    @patch("apps.remediation.generator.complete")
    def test_generate_patch_returns_validated_patch_on_valid_json(self, mock_complete):
        mock_complete.return_value = json.dumps(
            {
                "search_block": '    query = f"SELECT * FROM orders WHERE id = \'{order_id}\'"\n    cursor.execute(query)',
                "replace_block": '    query = "SELECT * FROM orders WHERE id = ?"\n    cursor.execute(query, (order_id,))',
                "explanation": "Used parameterized query to prevent SQL injection.",
            }
        )
        finding = MockFinding()
        result = generate_patch(finding, self.SOURCE, "python")
        self.assertIsInstance(result, GeneratedPatch)
        self.assertIn("SELECT * FROM orders WHERE id = ?", result.patch_result.source)
        self.assertEqual(result.explanation, "Used parameterized query to prevent SQL injection.")

    @override_settings(ANTHROPIC_API_KEY="test-key")
    @patch("apps.remediation.generator.complete")
    def test_generate_patch_retries_on_initial_syntax_error_and_recovers(self, mock_complete):
        mock_complete.side_effect = [
            # First attempt: invalid python syntax in replacement
            json.dumps(
                {
                    "search_block": '    query = f"SELECT * FROM orders WHERE id = \'{order_id}\'"',
                    "replace_block": "    def broken(",
                    "explanation": "Broken",
                }
            ),
            # Second attempt: valid replacement
            json.dumps(
                {
                    "search_block": '    query = f"SELECT * FROM orders WHERE id = \'{order_id}\'"',
                    "replace_block": '    query = "SELECT * FROM orders WHERE id = ?"',
                    "explanation": "Fixed",
                }
            ),
        ]
        finding = MockFinding()
        result = generate_patch(finding, self.SOURCE, "python", max_retries=1)
        self.assertIn('query = "SELECT * FROM orders WHERE id = ?"', result.patch_result.source)
        self.assertEqual(mock_complete.call_count, 2)


class PatchVerificationTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("patcher@example.com", "pass12345")
        self.submission = Submission.objects.create(
            user=self.user,
            source_type="snippet",
            language="python",
            status=SubmissionStatus.COMPLETED,
        )
        self.source = """\
def get_order(conn, order_id):
    cursor = conn.cursor()
    query = f"SELECT * FROM orders WHERE id = '{order_id}'"
    cursor.execute(query)
    return cursor.fetchall()
"""
        self.artifact = Artifact.objects.create(
            submission=self.submission,
            file_path="orders.py",
            content=self.source,
            language="python",
        )
        self.finding = Finding.objects.create(
            submission=self.submission,
            cwe_id="CWE-89",
            title="SQL injection",
            file_path="orders.py",
            line_start=3,
            line_end=4,
            severity="HIGH",
            source="both",
            confidence="high",
        )
        self.patch = Patch.objects.create(
            finding=self.finding,
            target_file="orders.py",
            search_block='    query = f"SELECT * FROM orders WHERE id = \'{order_id}\'"\n    cursor.execute(query)',
            replace_block='    query = "SELECT * FROM orders WHERE id = ?"\n    cursor.execute(query, (order_id,))',
            explanation="Parameterized query",
            status=PatchStatus.GENERATED,
        )

    def test_verify_patch_marks_verified_when_exploit_harness_fails(self):
        class StubExecutor:
            def available(self):
                return True, ""

            def execute(self, spec, workspace):
                # Exploit harness failed (exit 1) against patched code -> vulnerability neutralized!
                return SandboxExecution(exit_code=1, stdout="1 failed", duration_ms=250)

        generator = lambda f, c, l: "def test_exploit(): assert False"
        result = verify_patch(self.patch, executor=StubExecutor(), generator=generator)

        self.assertTrue(result.verified)
        self.assertEqual(result.verdict, Verdict.PATCH_VERIFIED)
        self.patch.refresh_from_db()
        self.assertEqual(self.patch.status, PatchStatus.VERIFIED)
        self.assertIsNotNone(self.patch.sandbox_run)
        self.assertEqual(self.patch.sandbox_run.run_type, RunType.PATCH_VERIFY)
        self.assertEqual(self.patch.sandbox_run.verdict, Verdict.PATCH_VERIFIED)

    def test_verify_patch_marks_failed_when_exploit_still_passes(self):
        class StubExecutor:
            def available(self):
                return True, ""

            def execute(self, spec, workspace):
                # Exploit still succeeded (exit 0) -> patch failed to fix flaw!
                return SandboxExecution(exit_code=0, stdout="1 passed", duration_ms=210)

        generator = lambda f, c, l: "def test_exploit(): assert True"
        result = verify_patch(self.patch, executor=StubExecutor(), generator=generator)

        self.assertFalse(result.verified)
        self.assertEqual(result.verdict, Verdict.EXPLOIT_CONFIRMED)
        self.patch.refresh_from_db()
        self.assertEqual(self.patch.status, PatchStatus.FAILED)

    def test_verify_patch_handles_sandbox_unavailable(self):
        class StubExecutor:
            def available(self):
                return False, "Docker daemon not running"

            def execute(self, spec, workspace):
                raise RuntimeError("unreachable")

        result = verify_patch(self.patch, executor=StubExecutor())
        self.assertFalse(result.verified)
        self.patch.refresh_from_db()
        self.assertEqual(self.patch.status, PatchStatus.FAILED)
        self.assertIn("Docker daemon not running", self.patch.error_message)


class RemediationAPITests(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user("apiuser@example.com", "pass12345")
        self.other_user = User.objects.create_user("other@example.com", "pass12345")
        self.client.force_authenticate(user=self.user)

        self.submission = Submission.objects.create(
            user=self.user,
            source_type="snippet",
            language="python",
            status=SubmissionStatus.COMPLETED,
        )
        self.source = "def calc(x):\n    return eval(x)\n"
        self.artifact = Artifact.objects.create(
            submission=self.submission,
            file_path="calc.py",
            content=self.source,
            language="python",
        )
        self.finding = Finding.objects.create(
            submission=self.submission,
            cwe_id="CWE-94",
            title="Code injection",
            file_path="calc.py",
            line_start=2,
            line_end=2,
            severity="CRITICAL",
            source="both",
            confidence="high",
        )

    def test_unauthenticated_request_rejected(self):
        self.client.logout()
        res = self.client.post(f"/api/findings/{self.finding.id}/remediate")
        self.assertEqual(res.status_code, 401)

    def test_other_user_finding_forbidden(self):
        self.client.force_authenticate(user=self.other_user)
        res = self.client.post(f"/api/findings/{self.finding.id}/remediate")
        self.assertEqual(res.status_code, 403)

    @patch("apps.remediation.views.generate_patch")
    @patch("apps.remediation.views.verify_patch")
    def test_remediate_finding_creates_patch_and_verifies(
        self, mock_verify, mock_gen_patch
    ):
        mock_gen_patch.return_value = GeneratedPatch(
            search_block="    return eval(x)",
            replace_block="    return int(x)",
            explanation="Replaced eval with int casting",
            patch_result=apply_search_replace(
                self.source, "    return eval(x)", "    return int(x)"
            ),
        )

        def fake_verify(patch_obj):
            patch_obj.status = PatchStatus.VERIFIED
            patch_obj.save()
            return PatchVerificationResult(
                patch_id=str(patch_obj.id),
                verified=True,
                verdict=Verdict.PATCH_VERIFIED,
                exit_code=1,
                duration_ms=100,
            )

        mock_verify.side_effect = fake_verify

        res = self.client.post(
            f"/api/findings/{self.finding.id}/remediate",
            {"verify": True},
            format="json",
        )
        self.assertEqual(res.status_code, 201)
        data = res.json()
        self.assertEqual(data["finding_id"], str(self.finding.id))
        self.assertEqual(data["target_file"], "calc.py")
        self.assertEqual(data["status"], "verified")
        self.assertEqual(data["search_block"], "    return eval(x)")
        self.assertEqual(data["replace_block"], "    return int(x)")

    def test_get_finding_patches_lists_all_patches(self):
        p1 = Patch.objects.create(
            finding=self.finding,
            target_file="calc.py",
            search_block="    return eval(x)",
            replace_block="    return int(x)",
            status=PatchStatus.VERIFIED,
        )
        res = self.client.get(f"/api/findings/{self.finding.id}/patches")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["id"], str(p1.id))
        self.assertTrue(data[0]["ast_valid"])
        self.assertEqual(data[0]["remediation_strategy"], "search_and_replace")

    def test_apply_patch_updates_artifact_content_and_triggers_rescan(self):
        patch_obj = Patch.objects.create(
            finding=self.finding,
            target_file="calc.py",
            search_block="    return eval(x)",
            replace_block="    return int(x)",
            status=PatchStatus.GENERATED,
        )
        with patch("apps.remediation.views.run_static_scan.delay") as mock_rescan:
            res = self.client.post(
                f"/api/findings/{self.finding.id}/apply",
                {"patch_id": str(patch_obj.id)},
                format="json",
            )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data["applied"])
        self.assertEqual(data["target_file"], "calc.py")
        self.artifact.refresh_from_db()
        self.assertIn("return int(x)", self.artifact.content)
        self.assertNotIn("return eval(x)", self.artifact.content)
        mock_rescan.assert_called_once_with(str(self.submission.pk))

    def test_apply_patch_rejects_other_user(self):
        self.client.force_authenticate(user=self.other_user)
        res = self.client.post(f"/api/findings/{self.finding.id}/apply", {}, format="json")
        self.assertEqual(res.status_code, 403)

    @override_settings(ANTHROPIC_API_KEY="", OPENAI_API_KEY="")
    def test_remediate_all_patches_multi_flaw_files_and_skips_dismissed(self):
        auth_src = (
            "import sqlite3, hashlib\n"
            "def login(user, pw):\n"
            "    cur = sqlite3.connect('a.db').cursor()\n"
            "    query = f\"SELECT id FROM accounts WHERE user = '{user}'\"\n"
            "    cur.execute(query)\n"
            "    hasher = hashlib.md5()\n"
            "    return hasher.hexdigest()\n"
        )
        auth_art = Artifact.objects.create(
            submission=self.submission,
            file_path="auth_service.py",
            content=auth_src,
            language="python",
        )
        Finding.objects.create(
            submission=self.submission,
            cwe_id="CWE-89",
            title="SQLi",
            file_path="auth_service.py",
            line_start=4,
            line_end=5,
            severity="CRITICAL",
            source="both",
            confidence="high",
        )
        Finding.objects.create(
            submission=self.submission,
            cwe_id="CWE-327",
            title="MD5",
            file_path="auth_service.py",
            line_start=6,
            line_end=6,
            severity="MEDIUM",
            source="static",
            confidence="high",
        )
        # Dismiss the original calc.py finding so batch repair skips it
        self.finding.dismissed = True
        self.finding.dismissed_note = "accepted"
        self.finding.save()

        with patch("apps.remediation.views.run_static_scan.delay") as mock_rescan:
            res = self.client.post(
                f"/api/submissions/{self.submission.id}/remediate-all",
                {"verify": False},
                format="json",
            )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["total_findings"], 2)
        self.assertEqual(data["patched_count"], 2)
        self.assertEqual(data["skipped_count"], 0)
        self.assertEqual(data["files_modified"], ["auth_service.py"])
        self.assertIsInstance(data["score_before"], float)
        self.assertIsInstance(data["score_after"], float)

        auth_art.refresh_from_db()
        self.assertIn("cur.execute(query, (user,))", auth_art.content)
        self.assertIn("hashlib.sha256()", auth_art.content)
        mock_rescan.assert_called_once_with(str(self.submission.pk))

    def test_remediate_all_rejects_other_user(self):
        self.client.force_authenticate(user=self.other_user)
        res = self.client.post(
            f"/api/submissions/{self.submission.id}/remediate-all",
            {},
            format="json",
        )
        self.assertEqual(res.status_code, 403)
