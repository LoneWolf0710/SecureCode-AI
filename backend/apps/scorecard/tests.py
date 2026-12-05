"""Comprehensive unit and API tests for the 5-dimension Scorecard Engine (guide §3, §8)."""
from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase
from rest_framework.test import APITestCase

from apps.accounts.models import UserRole
from apps.scorecard.calculators.architecture import calculate_architecture
from apps.scorecard.calculators.edge_case import calculate_edge_cases
from apps.scorecard.calculators.efficiency import calculate_efficiency
from apps.scorecard.calculators.engine import compute_scorecard
from apps.scorecard.calculators.maintainability import calculate_maintainability
from apps.scorecard.calculators.security import calculate_security
from apps.scorecard.models import Scorecard
from apps.submissions.models import Artifact, Confidence, Finding, Severity, Submission, SubmissionStatus

User = get_user_model()


class MockArtifact:
    def __init__(self, content: str, file_path: str = "app.py", language: str = "python"):
        self.content = content
        self.file_path = file_path
        self.language = language


class MockFinding:
    def __init__(
        self,
        severity: str = Severity.HIGH,
        confidence: str = Confidence.HIGH,
        dismissed: bool = False,
        cwe_id: str = "CWE-89",
        title: str = "SQL Injection",
    ):
        self.severity = severity
        self.confidence = confidence
        self.dismissed = dismissed
        self.cwe_id = cwe_id
        self.title = title
        self.id = "00000000-0000-0000-0000-000000000001"


class SecurityCalculatorTests(SimpleTestCase):
    def test_no_findings_yields_perfect_score(self):
        res = calculate_security([])
        self.assertEqual(res.score, 100.0)
        self.assertEqual(res.findings_penalized, 0)

    def test_penalties_applied_for_confirmed_severities(self):
        findings = [
            MockFinding(severity=Severity.CRITICAL),  # -25
            MockFinding(severity=Severity.HIGH),      # -15
            MockFinding(severity=Severity.MEDIUM),    # -8
            MockFinding(severity=Severity.LOW),       # -3
        ]
        res = calculate_security(findings)
        # 100 - (25 + 15 + 8 + 3) = 100 - 51 = 49.0
        self.assertEqual(res.score, 49.0)
        self.assertEqual(res.findings_penalized, 4)

    def test_unproven_ai_findings_do_not_penalize(self):
        findings = [
            MockFinding(severity=Severity.CRITICAL, confidence=Confidence.PENDING_PROOF),
            MockFinding(severity=Severity.HIGH, confidence=Confidence.HIGH),  # -15
        ]
        res = calculate_security(findings)
        self.assertEqual(res.score, 85.0)
        self.assertEqual(res.findings_penalized, 1)
        self.assertEqual(res.findings_exempt, 1)

    def test_dismissed_findings_do_not_penalize(self):
        findings = [
            MockFinding(severity=Severity.CRITICAL, dismissed=True),
            MockFinding(severity=Severity.MEDIUM, dismissed=False),  # -8
        ]
        res = calculate_security(findings)
        self.assertEqual(res.score, 92.0)
        self.assertEqual(res.findings_penalized, 1)
        self.assertEqual(res.findings_exempt, 1)

    def test_score_clamped_at_zero(self):
        findings = [MockFinding(severity=Severity.CRITICAL) for _ in range(6)]  # -150
        res = calculate_security(findings)
        self.assertEqual(res.score, 0.0)


class MaintainabilityCalculatorTests(SimpleTestCase):
    def test_clean_python_code_has_high_maintainability(self):
        code = """\
def add(a, b):
    return a + b

def multiply(a, b):
    return a * b
"""
        res = calculate_maintainability([MockArtifact(code)])
        self.assertGreater(res.score, 75.0)
        self.assertLessEqual(res.score, 100.0)

    def test_empty_artifacts_yields_100(self):
        res = calculate_maintainability([])
        self.assertEqual(res.score, 100.0)


class EfficiencyCalculatorTests(SimpleTestCase):
    def test_clean_code_has_perfect_efficiency(self):
        code = "def lookup(items, key):\n    return items.get(key)\n"
        res = calculate_efficiency([MockArtifact(code)])
        self.assertEqual(res.score, 100.0)
        self.assertEqual(len(res.anti_patterns), 0)

    def test_nested_loops_penalized(self):
        code = """\
def process(matrix):
    for row in matrix:
        for val in row:
            print(val)
"""
        res = calculate_efficiency([MockArtifact(code)])
        # Nested loop: -10 pts
        self.assertEqual(res.score, 90.0)
        self.assertEqual(len(res.anti_patterns), 1)
        self.assertEqual(res.anti_patterns[0]["type"], "nested_loop")

    def test_io_in_loop_penalized(self):
        code = """\
def process(files):
    for f in files:
        with open(f, 'r') as fp:
            data = fp.read()
"""
        res = calculate_efficiency([MockArtifact(code)])
        self.assertEqual(res.score, 90.0)
        self.assertEqual(len(res.anti_patterns), 1)
        self.assertEqual(res.anti_patterns[0]["type"], "io_in_loop")


class ArchitectureCalculatorTests(SimpleTestCase):
    def test_small_files_have_perfect_score(self):
        code = "x = 1\n" * 50
        res = calculate_architecture([MockArtifact(code)])
        self.assertEqual(res.score, 100.0)
        self.assertEqual(len(res.oversized_files), 0)

    def test_oversized_file_penalized(self):
        code = "x = 1\n" * 450
        res = calculate_architecture([MockArtifact(code)])
        self.assertLess(res.score, 100.0)
        self.assertEqual(len(res.oversized_files), 1)


class EdgeCaseCalculatorTests(SimpleTestCase):
    def test_guarded_functions_yield_high_score(self):
        code = """\
def process_user(user_id):
    if user_id is None:
        return None
    return user_id * 2

def safe_divide(a, b):
    try:
        return a / b
    except ZeroDivisionError:
        return 0
"""
        res = calculate_edge_cases([MockArtifact(code)])
        self.assertEqual(res.score, 100.0)
        self.assertEqual(res.total_entry_points, 2)
        self.assertEqual(res.guarded_entry_points, 2)

    def test_unguarded_functions_penalized(self):
        code = """\
def unguarded_divide(a, b):
    return a / b
"""
        res = calculate_edge_cases([MockArtifact(code)])
        self.assertEqual(res.score, 0.0)
        self.assertEqual(res.total_entry_points, 1)
        self.assertEqual(res.guarded_entry_points, 0)
        self.assertEqual(len(res.unguarded_functions), 1)


class ScorecardEngineTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("scdev@example.com", "pass12345")
        self.submission = Submission.objects.create(
            user=self.user,
            source_type="snippet",
            language="python",
            status=SubmissionStatus.COMPLETED,
        )
        self.artifact = Artifact.objects.create(
            submission=self.submission,
            file_path="service.py",
            content="""\
def safe_action(data):
    if not data:
        return None
    return data.strip()
""",
            language="python",
        )
        self.finding = Finding.objects.create(
            submission=self.submission,
            cwe_id="CWE-89",
            title="SQL Injection",
            file_path="service.py",
            line_start=1,
            line_end=4,
            severity=Severity.HIGH,
            source="both",
            confidence=Confidence.HIGH,
        )

    def test_compute_scorecard_produces_consistent_composite_score(self):
        res = compute_scorecard(self.submission)
        expected = round(
            (
                res.security.score
                + res.maintainability.score
                + res.efficiency.score
                + res.architecture.score
                + res.edge_case.score
            )
            / 5.0,
            1,
        )
        self.assertEqual(res.composite_score, expected)
        self.assertEqual(len(res.radar_coordinates), 5)
        self.assertIn("security", res.rubric_summary)
        self.assertIn("maintainability", res.rubric_summary)


class ScorecardAPITests(APITestCase):
    def setUp(self):
        self.dev_user = User.objects.create_user(
            "dev@example.com", "pass12345", role=UserRole.DEVELOPER
        )
        self.other_user = User.objects.create_user(
            "stranger@example.com", "pass12345", role=UserRole.DEVELOPER
        )
        self.evaluator_user = User.objects.create_user(
            "evaluator@example.com", "pass12345", role=UserRole.HIRING_MANAGER
        )
        self.client.force_authenticate(user=self.dev_user)

        self.submission = Submission.objects.create(
            user=self.dev_user,
            source_type="snippet",
            language="python",
            status=SubmissionStatus.COMPLETED,
        )
        self.artifact = Artifact.objects.create(
            submission=self.submission,
            file_path="app.py",
            content="def add(a, b):\n    if a is None:\n        return b\n    return a + b\n",
            language="python",
        )

    def test_unauthenticated_request_rejected(self):
        self.client.logout()
        res = self.client.get(f"/api/submissions/{self.submission.id}/scorecard")
        self.assertEqual(res.status_code, 401)

    def test_stranger_cannot_access_scorecard(self):
        self.client.force_authenticate(user=self.other_user)
        res = self.client.get(f"/api/submissions/{self.submission.id}/scorecard")
        self.assertEqual(res.status_code, 403)

    def test_evaluator_can_access_any_scorecard(self):
        self.client.force_authenticate(user=self.evaluator_user)
        res = self.client.get(f"/api/submissions/{self.submission.id}/scorecard")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["submission_id"], str(self.submission.id))
        self.assertIn("composite_score", data)
        self.assertEqual(len(data["radar_coordinates"]), 5)

    def test_owner_retrieves_computed_scorecard(self):
        res = self.client.get(f"/api/submissions/{self.submission.id}/scorecard")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["submission_id"], str(self.submission.id))
        self.assertGreaterEqual(data["composite_score"], 0.0)
        self.assertLessEqual(data["composite_score"], 100.0)
        # Verify persistence in database
        self.assertTrue(Scorecard.objects.filter(submission=self.submission).exists())

    def test_post_force_recomputes_scorecard(self):
        # Initial compute
        self.client.get(f"/api/submissions/{self.submission.id}/scorecard")
        initial = Scorecard.objects.get(submission=self.submission)

        # Force recompute
        res = self.client.post(f"/api/submissions/{self.submission.id}/scorecard")
        self.assertEqual(res.status_code, 200)
        refreshed = Scorecard.objects.get(submission=self.submission)
        self.assertEqual(initial.id, refreshed.id)
