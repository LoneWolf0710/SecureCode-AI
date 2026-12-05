"""Unit tests for the taxonomy mapper and normalizers (guide §11)."""
import json
from pathlib import Path

from django.test import SimpleTestCase

from .normalize import normalize_bandit, normalize_eslint, normalize_semgrep
from .taxonomy import (
    UNKNOWN_CWE,
    is_cwe_compatible,
    map_rule_to_cwe,
    owasp_for_cwe,
)

MAP_PATH = Path(__file__).parent / "taxonomy_map.json"


class TaxonomyMapperTests(SimpleTestCase):
    """Every rule ID in the map must resolve to a valid CWE-XXX identifier."""

    def test_map_file_is_valid_json_with_expected_sections(self):
        data = json.loads(MAP_PATH.read_text(encoding="utf-8"))
        for section in ("bandit", "semgrep", "eslint", "gosec", "cwe_owasp", "cwe_parents"):
            self.assertIn(section, data)

    def test_all_mapped_values_are_valid_cwe_ids(self):
        import re

        data = json.loads(MAP_PATH.read_text(encoding="utf-8"))
        pattern = re.compile(r"^CWE-\d+$")
        for tool in ("bandit", "semgrep", "eslint", "gosec"):
            for rule, cwe in data[tool].items():
                self.assertRegex(
                    cwe, pattern,
                    msg=f"{tool}:{rule} maps to invalid CWE '{cwe}'",
                )

    def test_known_bandit_rules_map_correctly(self):
        self.assertEqual(map_rule_to_cwe("bandit", "B608"), "CWE-89")   # SQLi
        self.assertEqual(map_rule_to_cwe("bandit", "B303"), "CWE-327")  # broken crypto

    def test_remaining_bandit_rules_map_to_security_cwes(self):
        expected = {
            "B202": "CWE-22",  # tarfile traversal
            "B508": "CWE-319",  # weak SNMP cryptography
            "B509": "CWE-319",  # weak SNMP cryptography
            "B704": "CWE-79",  # unsafe MarkupSafe escaping
        }
        for rule_id, cwe in expected.items():
            with self.subTest(rule_id=rule_id):
                self.assertEqual(map_rule_to_cwe("bandit", rule_id), cwe)

    def test_known_semgrep_rules_map_by_prefix(self):
        self.assertEqual(
            map_rule_to_cwe("semgrep", "python.lang.security.audit.sqli"), "CWE-89"
        )
        self.assertEqual(
            map_rule_to_cwe(
                "semgrep", "javascript.express.security.audit.xss.re-render"
            ),
            "CWE-79",
        )

    def test_unknown_rule_does_not_throw(self):
        self.assertEqual(map_rule_to_cwe("bandit", "B999"), UNKNOWN_CWE)
        self.assertEqual(map_rule_to_cwe("semgrep", "totally.unknown.rule"), UNKNOWN_CWE)
        self.assertEqual(map_rule_to_cwe("bandit", ""), UNKNOWN_CWE)

    def test_owasp_lookup(self):
        self.assertIn("Injection", owasp_for_cwe("CWE-89"))
        self.assertIn("Vulnerable and Outdated", owasp_for_cwe("CWE-477"))
        self.assertIn("Security Misconfiguration", owasp_for_cwe("CWE-703"))
        self.assertEqual(owasp_for_cwe("CWE-99999"), "")

    def test_all_mapped_cwes_have_non_empty_owasp_category(self):
        data = json.loads(MAP_PATH.read_text(encoding="utf-8"))
        cwes = set()
        for tool in ("bandit", "semgrep", "eslint", "gosec"):
            cwes.update(data[tool].values())
        for cwe in sorted(cwes):
            with self.subTest(cwe=cwe):
                category = owasp_for_cwe(cwe)
                self.assertTrue(bool(category), msg=f"{cwe} missing OWASP Top 10 category")


class CweCompatibilityTests(SimpleTestCase):
    def test_identical_cwes_compatible(self):
        self.assertTrue(is_cwe_compatible("CWE-89", "CWE-89"))

    def test_parent_child_compatible(self):
        # Direct parent/child (MITRE cwec 4.20): CWE-259 -> CWE-798
        self.assertTrue(is_cwe_compatible("CWE-259", "CWE-798"))
        # Direct parent/child: CWE-502 (unsafe deserialization) -> CWE-913
        self.assertTrue(is_cwe_compatible("CWE-502", "CWE-913"))
        # Shared specific parent: CWE-78 and CWE-88 both sit under CWE-77
        self.assertTrue(is_cwe_compatible("CWE-78", "CWE-88"))

    def test_cwe_89_is_not_compatible_with_command_injection(self):
        # MITRE lists CWE-89's parents as 74 and 943, so SQLi and OS command
        # injection are siblings. The previous map claimed CWE-77, which made
        # two unrelated sinks corroborate each other.
        self.assertFalse(is_cwe_compatible("CWE-89", "CWE-78"))

    def test_input_validation_umbrella_does_not_imply_equivalence(self):
        # CWE-20 sits above log injection (117) and buffer overflow (119) alike,
        # so a *shared* CWE-20 parent proves nothing. A direct parent link
        # (CWE-20 -> CWE-117) still counts, which is intentional.
        self.assertFalse(is_cwe_compatible("CWE-117", "CWE-119"))
        self.assertTrue(is_cwe_compatible("CWE-20", "CWE-117"))

    def test_generic_ancestor_does_not_imply_equivalence(self):
        """Sharing CWE-74 unifies XSS, SQLi and code injection; it proves nothing."""
        self.assertFalse(is_cwe_compatible("CWE-89", "CWE-79"))
        self.assertFalse(is_cwe_compatible("CWE-94", "CWE-89"))
        self.assertFalse(is_cwe_compatible("CWE-94", "CWE-79"))
        # CWE-693 unifies weak crypto with broken certificate validation
        self.assertFalse(is_cwe_compatible("CWE-327", "CWE-295"))

    def test_unrelated_cwes_incompatible(self):
        self.assertFalse(is_cwe_compatible("CWE-89", "CWE-327"))

    def test_unknown_cwe_incompatible_with_everything(self):
        self.assertFalse(is_cwe_compatible(UNKNOWN_CWE, "CWE-89"))
        self.assertFalse(is_cwe_compatible(UNKNOWN_CWE, UNKNOWN_CWE))


class BanditNormalizerTests(SimpleTestCase):
    RAW = {
        "results": [
            {
                "filename": "/tmp/repo/orders/views.py",
                "test_id": "B608",
                "issue_text": "Possible SQL injection through string formatting",
                "line_number": 48,
                "line_range": [46, 48],
                "code": 'query = f"SELECT * FROM orders WHERE id = \'{order_id}\'"',
                "issue_confidence": "HIGH",
                "issue_impact": "HIGH",
            }
        ]
    }

    def test_normalizes_to_canonical_shape(self):
        findings = normalize_bandit(self.RAW)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.cwe_id, "CWE-89")
        self.assertEqual(f.severity, "CRITICAL")  # HIGH confidence + HIGH impact
        self.assertEqual(f.source, "static")
        self.assertEqual(f.confidence, "high")
        self.assertEqual(f.file_path, "orders/views.py")  # temp prefix stripped
        self.assertEqual(f.line_start, 48)
        self.assertEqual(f.tool, "bandit")
        self.assertEqual(f.raw_rule_id, "B608")
        self.assertTrue(f.finding_id)

    def test_enclosing_symbol_resolution(self):
        symbols = {
            "orders/views.py": [
                {"name": "list_orders", "start_line": 40, "end_line": 60}
            ]
        }
        findings = normalize_bandit(self.RAW, symbols)
        self.assertEqual(findings[0].enclosing_symbol, "list_orders")


class SemgrepNormalizerTests(SimpleTestCase):
    RAW = {
        "results": [
            {
                "check_id": "python.lang.security.audit.sqli",
                "path": "app/db.py",
                "start": {"line": 10},
                "end": {"line": 12},
                "lines": "cursor.execute(query)",
                "extra": {
                    "message": "Possible SQL injection",
                    "severity": "ERROR",
                    "metadata": {"cwe": "CWE-89: SQL Injection", "owasp": "A03:2021 - Injection"},
                },
            }
        ]
    }

    def test_metadata_cwe_preferred_and_normalized(self):
        findings = normalize_semgrep(self.RAW)
        self.assertEqual(findings[0].cwe_id, "CWE-89")
        self.assertEqual(findings[0].severity, "HIGH")
        self.assertEqual(findings[0].owasp_category, "A03:2021 - Injection")
        self.assertEqual(findings[0].tool, "semgrep")

    def test_falls_back_to_taxonomy_when_metadata_missing(self):
        raw = {
            "results": [
                {
                    "check_id": "javascript.express.security.audit.xss.re-render",
                    "path": "server.js",
                    "start": {"line": 3},
                    "end": {"line": 3},
                    "lines": "res.send(req.query.q)",
                    "extra": {"message": "XSS", "severity": "ERROR", "metadata": {}},
                }
            ]
        }
        findings = normalize_semgrep(raw)
        self.assertEqual(findings[0].cwe_id, "CWE-79")


class EslintNormalizerTests(SimpleTestCase):
    RAW = [
        {
            "filePath": "src/app.js",
            "messages": [
                {
                    "ruleId": "no-eval",
                    "severity": 2,
                    "message": "eval can be harmful.",
                    "line": 2,
                    "column": 18,
                    "endLine": 2,
                },
                {
                    "ruleId": "no-script-url",
                    "severity": 2,
                    "message": "Script URL is a form of eval.",
                    "line": 5,
                    "endLine": 5,
                },
            ],
        }
    ]

    def test_maps_rules_to_cwe_and_owasp(self):
        findings = normalize_eslint(self.RAW)
        by_rule = {f.raw_rule_id: f for f in findings}
        self.assertEqual(by_rule["no-eval"].cwe_id, "CWE-94")
        self.assertEqual(by_rule["no-eval"].owasp_category, "A03:2021 - Injection")
        self.assertEqual(by_rule["no-script-url"].cwe_id, "CWE-601")
        self.assertEqual(by_rule["no-script-url"].owasp_category, "A01:2021 - Broken Access Control")

    def test_severity_and_location(self):
        finding = normalize_eslint(self.RAW)[0]
        self.assertEqual(finding.severity, "MEDIUM")
        self.assertEqual(finding.tool, "eslint")
        self.assertEqual(finding.source, "static")
        # Windows-style or absolute paths collapse to a repo-relative tail
        self.assertTrue(finding.file_path.endswith("app.js"))
        self.assertEqual(finding.line_start, 2)
        self.assertEqual(finding.line_end, 2)

    def test_warnings_are_lowered_and_parse_errors_skipped(self):
        raw = [
            {
                "filePath": "a.js",
                "messages": [
                    {"ruleId": None, "severity": 2, "message": "Parsing error: bad token"},
                    {"ruleId": "no-implied-eval", "severity": 1, "message": "implied eval", "line": 1},
                ],
            }
        ]
        findings = normalize_eslint(raw)
        self.assertEqual(len(findings), 1, "parse errors are not rule findings")
        self.assertEqual(findings[0].severity, "LOW")

    def test_unmapped_style_rules_are_dropped(self):
        raw = [{"filePath": "a.js", "messages": [
            {"ruleId": "semi", "severity": 2, "message": "Missing semicolon", "line": 1}
        ]}]
        self.assertEqual(normalize_eslint(raw), [])

    def test_accepts_an_empty_result_and_a_dict_wrapper(self):
        self.assertEqual(normalize_eslint([]), [])
        self.assertEqual(normalize_eslint({"results": []}), [])


class WorkspaceMaterializationTests(SimpleTestCase):
    def test_artifact_paths_cannot_write_outside_analysis_workspace(self):
        import tempfile

        from .runners import _materialize_workspace

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "workspace"
            root.mkdir()
            artifacts = [
                type("Artifact", (), {"file_path": "../escape.py", "content": "outside = True"})(),
                type("Artifact", (), {"file_path": "pkg/../../escape.js", "content": "outside = true"})(),
                type("Artifact", (), {"file_path": "safe/app.py", "content": "inside = True"})(),
            ]

            _materialize_workspace(artifacts, root)

            self.assertFalse((Path(temp_dir) / "escape.py").exists())
            self.assertFalse((Path(temp_dir) / "escape.js").exists())
            self.assertEqual((root / "safe" / "app.py").read_text(), "inside = True")

    def test_leading_dash_source_path_is_safe_for_cli_arguments(self):
        from .runners import _safe_workspace_path

        self.assertEqual(_safe_workspace_path("-main.py", Path("workspace")), "./-main.py")


class EslintRunnerTests(SimpleTestCase):
    """The adapter degrades like every other runner when the tool is absent."""

    def test_missing_binary_reports_unavailable_without_raising(self):
        from unittest.mock import patch

        from .runners import run_eslint

        with patch("apps.static_crosscheck.runners._eslint_path", return_value=None):
            result = run_eslint([], Path("."))
        self.assertFalse(result.available)
        self.assertIn("not found", result.error)

    def test_no_js_artifacts_returns_an_empty_success(self):
        from .runners import run_eslint

        artifact = type("A", (), {"file_path": "app.py", "language": "python", "content": "x=1"})()
        result = run_eslint([artifact], Path("."))
        self.assertTrue(result.available)
        self.assertEqual(result.raw, [])

    def test_gosec_stub_explains_the_v1_scope_exclusion(self):
        from .runners import run_gosec

        result = run_gosec([], Path("."))
        self.assertFalse(result.available)
        self.assertIn("v1 language scope", result.error)

    def test_tool_path_ignores_directories_and_frozen_uses_internal_tool(self):
        import sys
        import tempfile
        from unittest.mock import patch

        from .runners import _tool_cmd, _tool_path

        with tempfile.TemporaryDirectory() as tmp:
            # PyInstaller's _internal dir contains package folders named 'bandit'/'semgrep'
            (Path(tmp) / "bandit").mkdir()
            fake_exe = str(Path(tmp) / "securecode-backend.exe")
            with patch("apps.static_crosscheck.runners.shutil.which", return_value=None), patch.object(
                sys, "executable", fake_exe
            ), patch.object(
                sys, "_MEIPASS", tmp, create=True
            ), patch("django.conf.settings.STATIC_RESOURCES_DIR", tmp):
                self.assertIsNone(_tool_path("bandit"))

            with patch.object(sys, "frozen", True, create=True):
                self.assertEqual(_tool_cmd("bandit"), [sys.executable, "--internal-tool", "bandit"])
                self.assertEqual(_tool_cmd("semgrep"), [sys.executable, "--internal-tool", "semgrep"])
