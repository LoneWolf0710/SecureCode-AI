"""Sandbox verification tests (guide §11 / Phase 3 acceptance criteria).

Two layers:

* Mock-based tests — a fake Docker client and a fake LLM, so the suite stays
  green on hosts without Docker or an API key (the current dev host). They
  assert the isolation settings, timeout/OOM handling, harness contract,
  confidence promotion, stage wiring and the evidence API.
* Real-isolation tests — the guide's security integration tests (no network
  egress, OOM kill). Skipped unless ``SANDBOX_DOCKER_TESTS=1`` and a Docker
  daemon with the runner images is reachable.
"""
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import requests
from django.conf import settings as django_settings
from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings
from rest_framework.test import APITestCase

from apps.ai_reasoning.reasoning import AIReasoningResult
from apps.static_crosscheck.normalize import NormalizedFinding
from apps.submissions.ingestion import ingest_snippet
from apps.submissions.models import (
    Artifact,
    Confidence,
    Finding,
    SourceType,
    Submission,
    SubmissionStatus,
)
from apps.submissions.tasks import run_static_scan

from .harness import (
    HarnessError,
    build_harness_prompt,
    generate_harness,
    validate_harness,
)
from .models import RunType, SandboxRun, Verdict
from .runner import (
    CONTAINER_WORKDIR,
    DockerSandboxExecutor,
    SandboxExecution,
    SandboxSpec,
    container_kwargs,
    spec_for_language,
)
from .verification import verify_submission

User = get_user_model()

PY_SOURCE = '''\
import sqlite3


def get_order(order_id):
    conn = sqlite3.connect("app.db")
    query = f"SELECT * FROM orders WHERE id = '{order_id}'"
    return conn.cursor().execute(query).fetchone()
'''

PY_HARNESS = '''\
import importlib.util

import pytest


def _target():
    spec = importlib.util.spec_from_file_location(
        "target_under_test", "/sandbox/work/orders.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_sql_injection_returns_foreign_rows():
    target = _target()
    assert target.get_order("1' OR '1'='1") is not None
'''

JS_HARNESS = '''\
const target = require("/sandbox/work/app/service.js");

test("command injection executes the injected command", () => {
  expect(() => target.run("; id")).toBeDefined();
});
'''


# ---------------------------------------------------------------------------
# Fakes for the Docker SDK and the LLM
# ---------------------------------------------------------------------------
class FakeContainer:
    def __init__(
        self,
        status_code=0,
        stdout="1 passed",
        stderr="",
        wait_error=None,
        oom=False,
        logs_error=None,
    ):
        self.status_code = status_code
        self.stdout = stdout
        self.stderr = stderr
        self.wait_error = wait_error
        self.attrs = {"State": {"OOMKilled": oom}}
        self.logs_error = logs_error
        self.killed = False
        self.removed = False
        self.removed_force = None
        self.wait_timeout = None

    def wait(self, timeout=None):
        self.wait_timeout = timeout
        if self.wait_error:
            raise self.wait_error
        return {"StatusCode": self.status_code}

    def logs(self, stdout=True, stderr=False):
        if self.logs_error:
            raise self.logs_error
        return (self.stderr if stderr else self.stdout).encode()

    def reload(self):
        pass

    def kill(self):
        self.killed = True

    def remove(self, force=False):
        self.removed = True
        self.removed_force = force


class FakeContainers:
    def __init__(self, container=None, run_error=None):
        self.container = container
        self.run_error = run_error
        self.calls = []

    def run(self, **kwargs):
        self.calls.append(kwargs)
        if self.run_error:
            raise self.run_error
        return self.container


class FakeImages:
    def __init__(self, missing=False):
        self.missing = missing
        self.requested = []

    def get(self, image):
        self.requested.append(image)
        if self.missing:
            raise RuntimeError("no such image")
        return {"Id": "sha256:test"}


class FakeClient:
    def __init__(self, containers=None, ping_error=None, images=None):
        self.containers = containers or FakeContainers()
        self.ping_error = ping_error
        self.images = images or FakeImages()
        self.pinged = False

    def ping(self):
        self.pinged = True
        if self.ping_error:
            raise self.ping_error
        return True


class StubExecutor:
    """Verification-level fake: records what the orchestrator asked for."""

    def __init__(self, execution=None, available=True, reason=""):
        self.execution = execution or SandboxExecution(exit_code=0, stdout="1 passed")
        self._available = available
        self._reason = reason
        self.calls = []
        self.host_files = []

    def available(self):
        return self._available, self._reason

    def execute(self, spec, host_dir):
        self.host_files = sorted(
            str(path.relative_to(host_dir)).replace("\\", "/")
            for path in Path(host_dir).rglob("*")
            if path.is_file()
        )
        self.calls.append((spec, host_dir))
        return self.execution


def python_spec():
    return SandboxSpec(
        language="python",
        image="securecode/python-runner",
        command=("pytest", "-q"),
        timeout_seconds=10,
        memory_limit="512m",
        cpus="1",
        harness_filename="test_vulnerability.py",
    )


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------
class SandboxSpecTests(SimpleTestCase):
    def test_python_spec_uses_runner_image_and_pytest(self):
        spec = spec_for_language("python")
        self.assertEqual(spec.image, django_settings.SANDBOX_IMAGE_PYTHON)
        self.assertEqual(spec.command[0], "pytest")
        self.assertIn("test_vulnerability.py", spec.command[-1])
        self.assertEqual(spec.timeout_seconds, 10)

    def test_javascript_spec_uses_node_runner_and_jest(self):
        spec = spec_for_language("javascript")
        self.assertEqual(spec.image, django_settings.SANDBOX_IMAGE_NODE)
        self.assertEqual(spec.command[0], "npx")
        self.assertEqual(spec.command[1], "jest")
        self.assertIn("test_vulnerability.test.js", " ".join(spec.command))

    def test_typescript_spec_uses_node_runner_and_jest(self):
        spec = spec_for_language("typescript")
        self.assertEqual(spec.image, django_settings.SANDBOX_IMAGE_NODE)
        self.assertEqual(spec.command[0], "npx")
        self.assertEqual(spec.command[1], "jest")
        self.assertIn("test_vulnerability.test.ts", " ".join(spec.command))

    def test_languages_without_runner_are_rejected(self):
        for language in ("java", "c", "rust", "unknown", ""):
            self.assertIsNone(spec_for_language(language))

    @override_settings(SANDBOX_MEMORY="128m", SANDBOX_CPUS="0.5", SANDBOX_TIMEOUT_SECONDS=3)
    def test_spec_reads_settings_at_call_time(self):
        spec = spec_for_language("python")
        self.assertEqual(spec.memory_limit, "128m")
        self.assertEqual(spec.cpus, "0.5")
        self.assertEqual(spec.timeout_seconds, 3)

    def test_container_kwargs_harden_the_container(self):
        host_dir = Path(tempfile.gettempdir()) / "sandbox-host"
        kwargs = container_kwargs(python_spec(), host_dir)

        self.assertTrue(kwargs["network_disabled"], "'--network none' must be set")
        self.assertEqual(kwargs["mem_limit"], "512m")
        self.assertEqual(kwargs["memswap_limit"], "512m", "swap must be disabled")
        self.assertEqual(kwargs["nano_cpus"], 1_000_000_000)
        self.assertEqual(kwargs["pids_limit"], 128)
        self.assertEqual(kwargs["cap_drop"], ["ALL"])
        self.assertIn("no-new-privileges:true", kwargs["security_opt"])
        self.assertTrue(kwargs["init"])
        self.assertTrue(kwargs["detach"])
        volume = kwargs["volumes"][str(host_dir)]
        self.assertEqual(volume["bind"], CONTAINER_WORKDIR)
        self.assertEqual(volume["mode"], "ro", "workspace must be read-only")
        self.assertEqual(kwargs["working_dir"], CONTAINER_WORKDIR)


class DockerExecutorTests(SimpleTestCase):
    def test_available_reports_missing_sdk(self):
        with patch.object(
            DockerSandboxExecutor, "_get_client", side_effect=ImportError("no docker")
        ):
            ok, reason = DockerSandboxExecutor().available()
        self.assertFalse(ok)
        self.assertIn("Docker SDK not installed", reason)

    def test_available_reports_unreachable_daemon(self):
        client = FakeClient(ping_error=requests.exceptions.ConnectionError("refused"))
        ok, reason = DockerSandboxExecutor(client=client).available()
        self.assertFalse(ok)
        self.assertIn("Docker daemon unreachable", reason)

    def test_available_true_when_ping_succeeds(self):
        client = FakeClient()
        ok, reason = DockerSandboxExecutor(client=client).available()
        self.assertTrue(ok)
        self.assertEqual(reason, "")
        self.assertTrue(client.pinged)

    def test_image_present_true_when_image_exists(self):
        client = FakeClient()
        ok, reason = DockerSandboxExecutor(client=client).image_present(
            "securecode/python-runner"
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "")
        self.assertEqual(client.images.requested, ["securecode/python-runner"])

    def test_image_present_reports_missing_image_with_build_hint(self):
        client = FakeClient(images=FakeImages(missing=True))
        ok, reason = DockerSandboxExecutor(client=client).image_present(
            "securecode/python-runner"
        )
        self.assertFalse(ok)
        self.assertIn("not available", reason)
        self.assertIn("--profile sandbox build", reason)

    def test_confirmed_exit_zero(self):
        container = FakeContainer(status_code=0, stdout="1 passed")
        client = FakeClient(containers=FakeContainers(container))
        result = DockerSandboxExecutor(client=client).execute(
            python_spec(), Path(tempfile.gettempdir())
        )

        self.assertEqual(result.exit_code, 0)
        self.assertFalse(result.timed_out)
        self.assertFalse(result.oom_killed)
        self.assertEqual(result.error, "")
        self.assertIn("1 passed", result.stdout)
        self.assertEqual(container.wait_timeout, 10)
        self.assertTrue(container.removed)
        self.assertTrue(container.removed_force)
        kwargs = client.containers.calls[0]
        self.assertTrue(kwargs["network_disabled"])

    def test_timeout_kills_and_removes_the_container(self):
        container = FakeContainer(wait_error=requests.exceptions.ReadTimeout("timeout"))
        client = FakeClient(containers=FakeContainers(container))
        result = DockerSandboxExecutor(client=client).execute(
            python_spec(), Path(tempfile.gettempdir())
        )

        self.assertTrue(result.timed_out)
        self.assertIsNone(result.exit_code)
        self.assertIn("exceeded 10s", result.error)
        self.assertTrue(container.killed)
        self.assertTrue(container.removed)

    def test_oom_kill_is_flagged(self):
        container = FakeContainer(status_code=137, oom=True, stderr="Killed")
        client = FakeClient(containers=FakeContainers(container))
        result = DockerSandboxExecutor(client=client).execute(
            python_spec(), Path(tempfile.gettempdir())
        )

        self.assertEqual(result.exit_code, 137)
        self.assertTrue(result.oom_killed)
        self.assertFalse(result.timed_out)
        self.assertTrue(container.removed)

    def test_missing_image_reported_without_crashing(self):
        class ImageNotFound(Exception):
            pass

        client = FakeClient(
            containers=FakeContainers(run_error=ImageNotFound("no such image"))
        )
        result = DockerSandboxExecutor(client=client).execute(
            python_spec(), Path(tempfile.gettempdir())
        )

        self.assertFalse(result.started)
        self.assertIn("Sandbox image not built", result.error)
        self.assertIn("--profile sandbox build", result.error)

    def test_log_failure_does_not_lose_the_exit_code(self):
        container = FakeContainer(status_code=0, logs_error=RuntimeError("logs gone"))
        client = FakeClient(containers=FakeContainers(container))
        result = DockerSandboxExecutor(client=client).execute(
            python_spec(), Path(tempfile.gettempdir())
        )

        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.error, "")
        self.assertTrue(container.removed)


# ---------------------------------------------------------------------------
# Harness generation + validation
# ---------------------------------------------------------------------------
class HarnessValidationTests(SimpleTestCase):
    def test_accepts_python_harness_and_strips_fences(self):
        code = validate_harness({"harness_code": f"```python\n{PY_HARNESS}```"}, "python")
        self.assertIn("def test_sql_injection", code)
        self.assertNotIn("```", code)

    def test_accepts_javascript_harness(self):
        code = validate_harness({"harness_code": JS_HARNESS}, "javascript")
        self.assertIn("test(", code)

    def test_rejects_missing_or_empty_code(self):
        for payload in ({}, {"harness_code": ""}, {"harness_code": 42}):
            with self.assertRaises(Exception):
                validate_harness(payload, "python")

    def test_rejects_code_without_a_test(self):
        with self.assertRaises(Exception) as ctx:
            validate_harness({"harness_code": "print('not a test')"}, "python")
        self.assertIn("does not declare a test", str(ctx.exception))

    def test_rejects_network_use(self):
        code = "import requests\n\ndef test_x():\n    requests.get('http://x')\n"
        with self.assertRaises(Exception) as ctx:
            validate_harness({"harness_code": code}, "python")
        self.assertIn("may not use the network", str(ctx.exception))

    def test_rejects_javascript_fetch(self):
        code = "test('x', async () => { await fetch('http://x'); });"
        with self.assertRaises(Exception) as ctx:
            validate_harness({"harness_code": code}, "javascript")
        self.assertIn("may not use the network", str(ctx.exception))

    def test_rejects_python_with_a_syntax_error(self):
        # Observed live: a model can omit a closing paren inside the import
        # recipe and still declare a test. A container run would report an opaque
        # ERROR verdict; catching it here turns it into a correctable rejection.
        code = (
            "import importlib.util\n"
            "_spec = importlib.util.spec_from_file_location(\n"
            '    "t", "/sandbox/work/orders.py"\n'
            "target = importlib.util.module_from_spec(_spec)\n"
            "\n\n"
            "def test_x():\n"
            "    assert True\n"
        )
        with self.assertRaises(Exception) as ctx:
            validate_harness({"harness_code": code}, "python")
        self.assertIn("not valid Python", str(ctx.exception))

    def test_accepts_python_that_compiles(self):
        code = "import sqlite3\n\n\ndef test_x():\n    assert sqlite3\n"
        self.assertIn("def test_x", validate_harness({"harness_code": code}, "python"))

    def test_rejects_oversized_harness(self):
        code = "def test_x():\n    pass\n" + "#" * 20_000
        with self.assertRaises(Exception) as ctx:
            validate_harness({"harness_code": code}, "python")
        self.assertIn("too long", str(ctx.exception))

    def test_prompt_carries_finding_and_import_recipe(self):
        finding = type(
            "F",
            (),
            {
                "cwe_id": "CWE-89",
                "title": "SQL injection",
                "file_path": "orders.py",
                "line_start": 6,
                "line_end": 6,
                "enclosing_symbol": "get_order",
                "explanation": "f-string query",
                "exploit_hypothesis": "payload returns all rows",
            },
        )()
        prompt = build_harness_prompt(finding, PY_SOURCE, "python")
        self.assertIn("CWE-89", prompt)
        self.assertIn("/sandbox/work/orders.py", prompt)
        self.assertIn("importlib.util", prompt)
        self.assertIn("payload returns all rows", prompt)


class HarnessGenerationTests(SimpleTestCase):
    @override_settings(ANTHROPIC_API_KEY="test-key", AI_PROVIDER="anthropic")
    def test_retries_once_then_succeeds(self):
        import json

        good = json.dumps({"harness_code": PY_HARNESS, "rationale": "proves SQLi"})
        finding = _fake_finding()
        with patch(
            "apps.sandbox.harness.complete", side_effect=['{"nope": true}', good]
        ) as mocked:
            code = generate_harness(finding, PY_SOURCE, "python", max_retries=1)
        self.assertEqual(mocked.call_count, 2)
        self.assertIn("def test_", code)

    @override_settings(ANTHROPIC_API_KEY="test-key", AI_PROVIDER="anthropic")
    def test_gives_up_after_repeated_violations(self):
        with patch("apps.sandbox.harness.complete", return_value='{"nope": true}'):
            with self.assertRaises(HarnessError) as ctx:
                generate_harness(_fake_finding(), PY_SOURCE, "python", max_retries=1)
        self.assertIn("after 2 attempt", str(ctx.exception))

    @override_settings(ANTHROPIC_API_KEY="", OPENAI_API_KEY="")
    def test_missing_key_raises_instead_of_calling(self):
        with patch("apps.sandbox.harness.complete") as mocked:
            with self.assertRaises(HarnessError) as ctx:
                generate_harness(_fake_finding(), PY_SOURCE, "python")
        mocked.assert_not_called()
        self.assertIn("no LLM API key", str(ctx.exception))

    @override_settings(ANTHROPIC_API_KEY="test-key", AI_PROVIDER="anthropic")
    def test_provider_error_is_wrapped(self):
        from apps.ai_reasoning.client import LLMError

        with patch("apps.sandbox.harness.complete", side_effect=LLMError("boom")):
            with self.assertRaises(HarnessError) as ctx:
                generate_harness(_fake_finding(), PY_SOURCE, "python")
        self.assertIn("harness generation failed", str(ctx.exception))


def _fake_finding():
    return type(
        "F",
        (),
        {
            "cwe_id": "CWE-89",
            "title": "SQL injection",
            "file_path": "orders.py",
            "line_start": 6,
            "line_end": 6,
            "enclosing_symbol": "get_order",
            "explanation": "f-string query",
            "exploit_hypothesis": "payload returns all rows",
        },
    )()


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------
@override_settings(ANTHROPIC_API_KEY="test-key", AI_PROVIDER="anthropic")
class VerificationTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("dev@example.com", "pass12345")
        self.submission = Submission.objects.create(
            user=self.user, source_type=SourceType.SNIPPET, language="python"
        )
        Artifact.objects.create(
            submission=self.submission,
            file_path="orders.py",
            content=PY_SOURCE,
            language="python",
            size_bytes=len(PY_SOURCE),
        )
        self.finding = self._finding()

    def _finding(self, **overrides):
        fields = {
            "cwe_id": "CWE-89",
            "title": "SQL injection",
            "file_path": "orders.py",
            "line_start": 6,
            "line_end": 6,
            "enclosing_symbol": "get_order",
            "snippet": "query = f\"SELECT ... '{order_id}'\"",
            "severity": "HIGH",
            "source": "ai",
            "confidence": Confidence.PENDING_PROOF,
            "explanation": "f-string interpolation into SQL",
            "exploit_hypothesis": "1' OR '1'='1 returns every row",
            "tool": "ai",
        }
        fields.update(overrides)
        return Finding.objects.create(submission=self.submission, **fields)

    def _verify(self, execution=None, executor=None, generator=None):
        return verify_submission(
            self.submission,
            executor=executor
            or StubExecutor(execution or SandboxExecution(exit_code=0, stdout="1 passed")),
            generator=generator or (lambda finding, source, language: PY_HARNESS),
        )

    def test_confirmed_promotes_finding_to_verified(self):
        report = self._verify()

        self.assertEqual(report.runs, 1)
        self.assertEqual(report.confirmed, 1)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.confidence, Confidence.VERIFIED)

        run = SandboxRun.objects.get(finding=self.finding)
        self.assertEqual(run.verdict, Verdict.EXPLOIT_CONFIRMED)
        self.assertEqual(run.run_type, RunType.EXPLOIT_PROOF)
        self.assertEqual(run.image, django_settings.SANDBOX_IMAGE_PYTHON)
        self.assertTrue(run.network_disabled)
        self.assertEqual(run.memory_limit, "512m")
        self.assertEqual(run.cpu_limit, "1")
        self.assertIn("def test_", run.test_harness_code)
        self.assertIn("1 passed", run.stdout_logs)

    def test_harness_and_target_are_materialized_read_only(self):
        executor = StubExecutor()
        self._verify(executor=executor)

        self.assertTrue(executor.calls)
        self.assertIn("orders.py", executor.host_files)
        self.assertIn("test_vulnerability.py", executor.host_files)

    def test_unreproduced_exploit_keeps_pending_proof(self):
        report = self._verify(SandboxExecution(exit_code=1, stderr="1 failed"))

        self.assertEqual(report.failed, 1)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.confidence, Confidence.PENDING_PROOF)
        self.assertEqual(
            SandboxRun.objects.get().verdict, Verdict.EXPLOIT_FAILED
        )

    def test_timeout_is_recorded_without_changing_confidence(self):
        report = self._verify(
            SandboxExecution(timed_out=True, error="execution exceeded 10s")
        )

        self.assertEqual(report.timed_out, 1)
        run = SandboxRun.objects.get()
        self.assertEqual(run.verdict, Verdict.TIMEOUT)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.confidence, Confidence.PENDING_PROOF)

    def test_oom_kill_is_error_not_a_negative_proof(self):
        report = self._verify(
            SandboxExecution(exit_code=137, oom_killed=True)
        )

        self.assertEqual(report.errored, 1)
        run = SandboxRun.objects.get()
        self.assertEqual(run.verdict, Verdict.ERROR)
        self.assertTrue(run.oom_killed)
        self.assertIn("OOMKilled", run.error_message)

    def test_generation_failure_records_error_without_a_run(self):
        def boom(finding, source, language):
            raise HarnessError("model produced no test")

        report = self._verify(generator=boom)

        self.assertEqual(report.runs, 0)
        self.assertEqual(report.errored, 1)
        self.assertIn("model produced no test", " ".join(report.errors))
        self.assertEqual(SandboxRun.objects.count(), 0)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.confidence, Confidence.PENDING_PROOF)

    def test_dismissed_findings_are_not_verified(self):
        self.finding.dismissed = True
        self.finding.save(update_fields=["dismissed"])
        executor = StubExecutor()

        report = self._verify(executor=executor)

        self.assertEqual(report.runs, 0)
        self.assertIn("no ai-only findings", report.skipped_reason)
        self.assertEqual(executor.calls, [])

    def test_high_confidence_static_findings_are_not_verified(self):
        self.finding.source = "static"
        self.finding.confidence = Confidence.HIGH
        self.finding.save(update_fields=["source", "confidence"])

        report = self._verify()
        self.assertEqual(report.runs, 0)

    @override_settings(ANTHROPIC_API_KEY="", OPENAI_API_KEY="")
    def test_missing_llm_key_skips_the_stage(self):
        executor = StubExecutor()
        report = self._verify(executor=executor)

        self.assertFalse(report.available)
        self.assertIn("no LLM API key", report.skipped_reason)
        self.assertEqual(executor.calls, [])
        self.assertEqual(SandboxRun.objects.count(), 0)

    def test_unavailable_docker_skips_the_stage(self):
        executor = StubExecutor(
            available=False, reason="Docker SDK not installed (pip install 'docker>=7.0')"
        )
        report = self._verify(executor=executor)

        self.assertFalse(report.available)
        self.assertIn("Docker SDK not installed", report.skipped_reason)
        self.assertEqual(SandboxRun.objects.count(), 0)

    @override_settings(SANDBOX_MAX_FINDINGS=1)
    def test_run_cap_limits_containers_per_submission(self):
        self._finding(line_start=9, title="Second SQLi", snippet="other")
        executor = StubExecutor()

        report = self._verify(executor=executor)

        self.assertEqual(report.runs, 1)
        self.assertEqual(len(executor.calls), 1)

    def test_language_without_runner_is_reported(self):
        self.submission.language = "java"
        self.submission.save(update_fields=["language"])
        Artifact.objects.filter(submission=self.submission).update(language="java")

        report = self._verify()

        self.assertEqual(report.runs, 0)
        self.assertEqual(report.errored, 1)
        self.assertIn("no sandbox runner for language 'java'", " ".join(report.errors))
        self.assertEqual(SandboxRun.objects.count(), 0)


# ---------------------------------------------------------------------------
# Pipeline wiring
# ---------------------------------------------------------------------------
def ai_only_finding():
    return NormalizedFinding(
        finding_id="11111111-1111-1111-1111-111111111111",
        cwe_id="CWE-89",
        owasp_category="A03:2021 Injection",
        title="SQL injection in get_order",
        file_path="orders.py",
        line_start=6,
        line_end=6,
        enclosing_symbol="get_order",
        snippet="query = f\"SELECT ... '{order_id}'\"",
        severity="HIGH",
        source="ai",
        confidence="pending_proof",
        explanation="f-string interpolation into SQL",
        exploit_hypothesis="1' OR '1'='1 returns every row",
        tool="ai",
        raw_rule_id="",
    )


@override_settings(ANTHROPIC_API_KEY="", OPENAI_API_KEY="")
class SandboxPipelineTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("dev@example.com", "pass12345")
        self.submission = Submission.objects.create(
            user=self.user, source_type=SourceType.SNIPPET, language="python"
        )
        ingest_snippet(self.submission, PY_SOURCE, "orders.py")
        self.ai_result = AIReasoningResult(
            available=True, findings=[ai_only_finding()], chunks_analyzed=1
        )

    @override_settings(ANTHROPIC_API_KEY="test-key", AI_PROVIDER="anthropic")
    def test_ai_only_finding_is_verified_and_stage_trail_records_it(self):
        executor = StubExecutor()
        with patch("apps.submissions.tasks.run_all_static_tools", return_value=[]), patch(
            "apps.submissions.tasks.run_ai_reasoning", return_value=self.ai_result
        ), patch(
            "apps.sandbox.verification.generate_harness", return_value=PY_HARNESS
        ), patch(
            "apps.sandbox.verification.DockerSandboxExecutor", return_value=executor
        ):
            result = run_static_scan(str(self.submission.pk))

        self.submission.refresh_from_db()
        self.assertEqual(self.submission.status, SubmissionStatus.COMPLETED)
        self.assertEqual(result["sandbox"]["confirmed"], 1)
        self.assertEqual(result["sandbox"]["runs"], 1)
        stages = list(self.submission.events.values_list("stage", flat=True))
        self.assertIn("verifying", stages)
        self.assertIn("sandbox_complete", stages)
        self.assertEqual(stages[-1], "completed")

        finding = Finding.objects.get(submission=self.submission)
        self.assertEqual(finding.confidence, Confidence.VERIFIED)
        self.assertEqual(finding.source, "ai")
        self.assertEqual(
            SandboxRun.objects.get(finding=finding).verdict,
            Verdict.EXPLOIT_CONFIRMED,
        )

    @override_settings(ANTHROPIC_API_KEY="", OPENAI_API_KEY="")
    def test_missing_key_marks_stage_skipped(self):
        with patch("apps.submissions.tasks.run_all_static_tools", return_value=[]), patch(
            "apps.submissions.tasks.run_ai_reasoning", return_value=self.ai_result
        ):
            result = run_static_scan(str(self.submission.pk))

        self.submission.refresh_from_db()
        self.assertEqual(self.submission.status, SubmissionStatus.COMPLETED)
        self.assertIn("no LLM API key", result["sandbox"]["skipped"])
        self.assertTrue(
            self.submission.events.filter(stage="sandbox_skipped").exists()
        )

    def test_sandbox_crash_cannot_fail_the_submission(self):
        with patch("apps.submissions.tasks.run_all_static_tools", return_value=[]), patch(
            "apps.submissions.tasks.run_ai_reasoning", return_value=self.ai_result
        ), patch(
            "apps.submissions.tasks.verify_submission",
            side_effect=RuntimeError("docker exploded"),
        ):
            result = run_static_scan(str(self.submission.pk))

        self.submission.refresh_from_db()
        self.assertEqual(self.submission.status, SubmissionStatus.COMPLETED)
        self.assertNotIn("error", result)
        event = self.submission.events.filter(stage="sandbox_skipped").last()
        self.assertIn("crashed", event.message)

    def test_static_only_scan_skips_sandbox(self):
        with patch("apps.submissions.tasks.run_all_static_tools", return_value=[]), patch(
            "apps.submissions.tasks.run_ai_reasoning",
            return_value=AIReasoningResult(available=True, findings=[], chunks_analyzed=1),
        ):
            result = run_static_scan(str(self.submission.pk))

        self.assertEqual(result["sandbox"]["runs"], 0)
        self.assertIn("no ai-only findings", result["sandbox"]["skipped"])


# ---------------------------------------------------------------------------
# Evidence API
# ---------------------------------------------------------------------------
class SandboxEvidenceApiTests(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user("dev@example.com", "pass12345")
        self.submission = Submission.objects.create(
            user=self.user, source_type=SourceType.SNIPPET, language="python"
        )
        self.finding = Finding.objects.create(
            submission=self.submission,
            cwe_id="CWE-89",
            title="SQL injection",
            file_path="orders.py",
            line_start=6,
            line_end=6,
            severity="HIGH",
            source="ai",
            confidence=Confidence.VERIFIED,
            tool="ai",
        )
        self.run = SandboxRun.objects.create(
            finding=self.finding,
            run_type=RunType.EXPLOIT_PROOF,
            language="python",
            image="securecode/python-runner",
            test_harness_code=PY_HARNESS,
            verdict=Verdict.EXPLOIT_CONFIRMED,
            exit_code=0,
            stdout_logs="1 passed in 0.42s",
            stderr_logs="",
            duration_ms=1234,
            memory_limit="512m",
            cpu_limit="1",
        )
        self.client.force_authenticate(user=self.user)

    def test_finding_detail_returns_the_full_evidence_chain(self):
        response = self.client.get(f"/api/findings/{self.finding.pk}")

        self.assertEqual(response.status_code, 200)
        runs = response.json()["sandbox_runs"]
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["verdict"], "EXPLOIT_CONFIRMED")
        self.assertEqual(runs[0]["stdout_logs"], "1 passed in 0.42s")
        self.assertIn("def test_", runs[0]["test_harness_code"])
        self.assertTrue(runs[0]["network_disabled"])
        self.assertEqual(runs[0]["duration_ms"], 1234)

    def test_findings_list_stays_light(self):
        response = self.client.get(f"/api/submissions/{self.submission.pk}/findings")

        self.assertEqual(response.status_code, 200)
        self.assertNotIn("sandbox_runs", response.json()["results"][0])

    def test_evidence_is_owner_scoped(self):
        other = User.objects.create_user("other@example.com", "pass12345")
        self.client.force_authenticate(user=other)

        response = self.client.get(f"/api/findings/{self.finding.pk}")
        self.assertEqual(response.status_code, 404)


# ---------------------------------------------------------------------------
# Real isolation tests (Docker host only)
# ---------------------------------------------------------------------------
NETWORK_HARNESS = '''\
import socket

import pytest


def test_network_egress_is_blocked():
    with pytest.raises(OSError):
        socket.create_connection(("1.1.1.1", 53), timeout=3)
'''

MEMORY_HARNESS = '''\
def test_memory_exhaustion_is_contained():
    blocks = []
    for _ in range(40):
        blocks.append(bytearray(64 * 1024 * 1024))
'''


SQLI_SOURCE = '''\
import sqlite3


def build_query(order_id):
    return f"SELECT * FROM orders WHERE id = '{order_id}'"


def find_orders(conn, order_id):
    return conn.execute(build_query(order_id)).fetchall()
'''

SQLI_PROOF_HARNESS = '''\
import importlib.util
import sqlite3


def _target():
    spec = importlib.util.spec_from_file_location(
        "target_under_test", "/sandbox/work/orders.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_injection_returns_rows_it_should_not():
    target = _target()
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE orders (id TEXT, note TEXT)")
    conn.executemany(
        "INSERT INTO orders VALUES (?, ?)", [("1", "a"), ("2", "b")]
    )
    rows = target.find_orders(conn, "1' OR '1'='1")
    assert len(rows) == 2, f"expected both rows, got {rows!r}"
'''


def _docker_tests_enabled() -> bool:
    return os.environ.get("SANDBOX_DOCKER_TESTS") == "1"


def _require_docker(test) -> None:
    """Skip with an actionable reason when the daemon or image is absent."""
    executor = DockerSandboxExecutor()
    usable, reason = executor.available()
    if not usable:
        test.skipTest(reason)
    spec = spec_for_language("python")
    if spec is None:
        test.skipTest("no python runner image configured")
    present, reason = executor.image_present(spec.image)
    if not present:
        test.skipTest(reason)


@unittest.skipUnless(
    _docker_tests_enabled(), "real Docker isolation tests (set SANDBOX_DOCKER_TESTS=1)"
)
class SandboxIsolationTests(SimpleTestCase):
    """Guide Phase 3 security integration tests; require a Docker daemon."""

    def setUp(self):
        _require_docker(self)
        self.executor = DockerSandboxExecutor()
        self.workspace = Path(tempfile.mkdtemp(prefix="sandbox_isolation_"))
        self.addCleanup(shutil.rmtree, self.workspace, ignore_errors=True)
        self.spec = spec_for_language("python")

    def _run(self, harness: str):
        (self.workspace / "test_vulnerability.py").write_text(harness, encoding="utf-8")
        return self.executor.execute(self.spec, self.workspace)

    def test_outbound_network_call_fails(self):
        execution = self._run(NETWORK_HARNESS)

        self.assertEqual(execution.error, "")
        self.assertFalse(execution.timed_out)
        self.assertEqual(execution.exit_code, 0, execution.stderr)
        self.assertIn("1 passed", execution.stdout)

    def test_memory_exhaustion_is_oom_killed(self):
        execution = self._run(MEMORY_HARNESS)

        self.assertFalse(execution.timed_out)
        self.assertTrue(execution.oom_killed, "container must be OOMKilled, not swap")


@unittest.skipUnless(
    _docker_tests_enabled(), "real Docker end-to-end test (set SANDBOX_DOCKER_TESTS=1)"
)
class SandboxEndToEndTests(TestCase):
    """Acceptance criterion: an AI-only SQLi is proven in a real container.

    The harness is injected rather than generated so this test does not need an
    LLM key; everything else (artifacts on disk, container, verdict, confidence
    promotion, evidence row) is the production path.
    """

    def setUp(self):
        _require_docker(self)
        self.user = User.objects.create_user("e2e@example.com", "pass12345")
        self.submission = Submission.objects.create(
            user=self.user, source_type=SourceType.SNIPPET, language="python"
        )
        ingest_snippet(self.submission, SQLI_SOURCE, "orders.py")
        self.finding = Finding.objects.create(
            submission=self.submission,
            cwe_id="CWE-89",
            title="SQL injection in build_query",
            file_path="orders.py",
            line_start=5,
            line_end=5,
            enclosing_symbol="build_query",
            snippet="return f\"SELECT * FROM orders WHERE id = '{order_id}'\"",
            severity="HIGH",
            source="ai",
            confidence=Confidence.PENDING_PROOF,
            explanation="unsanitized interpolation into SQL",
            exploit_hypothesis="1' OR '1'='1 returns every row",
            tool="ai",
        )

    @override_settings(ANTHROPIC_API_KEY="test-key", AI_PROVIDER="anthropic")
    def test_ai_only_sqli_is_confirmed_and_promoted(self):
        report = verify_submission(
            self.submission,
            executor=DockerSandboxExecutor(),
            generator=lambda finding, source, language: SQLI_PROOF_HARNESS,
        )

        self.assertEqual(report.runs, 1, report.errors)
        self.assertEqual(report.confirmed, 1, report.errors)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.confidence, Confidence.VERIFIED)

        run = SandboxRun.objects.get(finding=self.finding)
        self.assertEqual(run.verdict, Verdict.EXPLOIT_CONFIRMED)
        self.assertEqual(run.exit_code, 0)
        self.assertTrue(run.network_disabled)
        self.assertGreater(run.duration_ms, 0)
        self.assertIn("1 passed", run.stdout_logs)
        self.assertEqual(run.error_message, "")
