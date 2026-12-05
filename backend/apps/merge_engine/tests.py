"""Merge engine tests (guide §11): synthetic permutations, 100% coverage.

Covers the fuzzy matcher, the confidence matrix, severity reconciliation, and
the static-vs-static de-duplication that keeps one sink from being counted
twice.
"""
import uuid

from django.test import SimpleTestCase

from apps.static_crosscheck.normalize import NormalizedFinding

from .matcher import (
    are_findings_equivalent,
    match_priority,
    max_severity,
    severity_rank,
)
from .merge import merge_findings, reconcile_static_findings

SEMGREP_RULE = "python.lang.security.audit.sqli"


def finding(**overrides) -> NormalizedFinding:
    """A static HIGH CWE-89 finding at orders/views.py:48 in get_order."""
    base = dict(
        finding_id=str(uuid.uuid4()),
        cwe_id="CWE-89",
        owasp_category="A03:2021 - Injection",
        title="SQL injection",
        file_path="orders/views.py",
        line_start=48,
        line_end=48,
        enclosing_symbol="get_order",
        snippet="cursor.execute(query)",
        severity="HIGH",
        source="static",
        confidence="high",
        explanation="Static explanation",
        exploit_hypothesis="Static hypothesis",
        tool="semgrep",
        raw_rule_id=SEMGREP_RULE,
    )
    base.update(overrides)
    return NormalizedFinding(**base)


def ai_finding(**overrides) -> NormalizedFinding:
    base = dict(
        source="ai",
        confidence="pending_proof",
        tool="ai",
        raw_rule_id="",
        explanation="AI explanation",
        exploit_hypothesis="order_id is concatenated into SQL",
    )
    base.update(overrides)
    return finding(**base)


class EquivalenceTests(SimpleTestCase):
    """Same file -> CWE compatibility -> symbol match -> +/- 5 line window."""

    def test_identical_location_is_equivalent(self):
        self.assertTrue(are_findings_equivalent(finding(), finding()))

    def test_different_file_is_never_equivalent(self):
        self.assertFalse(
            are_findings_equivalent(finding(), finding(file_path="orders/other.py"))
        )

    def test_four_lines_apart_merges(self):
        # Phase 2 acceptance criterion: an AI finding 4 lines above a Semgrep
        # finding with a compatible CWE must merge.
        self.assertTrue(
            are_findings_equivalent(
                finding(line_start=44, enclosing_symbol=""),
                finding(line_start=48, enclosing_symbol=""),
            )
        )

    def test_exactly_five_lines_apart_merges(self):
        self.assertTrue(
            are_findings_equivalent(
                finding(line_start=43, enclosing_symbol=""),
                finding(line_start=48, enclosing_symbol=""),
            )
        )

    def test_six_lines_apart_does_not_merge(self):
        self.assertFalse(
            are_findings_equivalent(
                finding(line_start=42, enclosing_symbol=""),
                finding(line_start=48, enclosing_symbol=""),
            )
        )

    def test_same_enclosing_symbol_merges_across_distance(self):
        # Guide §2.3: the symbol check short-circuits the line window.
        self.assertTrue(
            are_findings_equivalent(finding(line_start=10), finding(line_start=90))
        )

    def test_different_symbols_outside_window_do_not_merge(self):
        self.assertFalse(
            are_findings_equivalent(
                finding(line_start=10, enclosing_symbol="get_order"),
                finding(line_start=90, enclosing_symbol="list_orders"),
            )
        )

    def test_incompatible_cwe_does_not_merge_even_on_same_line(self):
        self.assertFalse(
            are_findings_equivalent(finding(), finding(cwe_id="CWE-327"))
        )

    def test_parent_child_cwes_are_compatible(self):
        self.assertTrue(
            are_findings_equivalent(finding(cwe_id="CWE-259"), finding(cwe_id="CWE-798"))
        )

    def test_sqli_and_command_injection_do_not_merge(self):
        # Siblings per MITRE (CWE-89 parents: 74, 943) — a hardcoded SQLi and an
        # OS-command sink in one function are different defects.
        self.assertFalse(
            are_findings_equivalent(finding(cwe_id="CWE-89"), finding(cwe_id="CWE-78"))
        )

    def test_sibling_injection_classes_do_not_merge(self):
        # Both CWE-79 and CWE-89 list CWE-74 (Injection) as a parent, but an XSS
        # is not corroboration for a SQL injection.
        self.assertFalse(
            are_findings_equivalent(finding(cwe_id="CWE-89"), finding(cwe_id="CWE-79"))
        )

    def test_unknown_cwe_never_merges(self):
        self.assertFalse(
            are_findings_equivalent(finding(cwe_id="CWE-0"), finding(cwe_id="CWE-0"))
        )

    def test_missing_symbol_on_one_side_falls_back_to_line_window(self):
        self.assertTrue(
            are_findings_equivalent(
                finding(enclosing_symbol=""),
                finding(enclosing_symbol="get_order", line_start=50),
            )
        )

    def test_windows_paths_are_normalized(self):
        self.assertTrue(
            are_findings_equivalent(
                finding(file_path="orders\\views.py"),
                finding(file_path="./orders/views.py"),
            )
        )


class MatchPriorityTests(SimpleTestCase):
    def test_shared_symbol_outranks_a_closer_line(self):
        target = finding(line_start=48)
        same_symbol = finding(line_start=52, enclosing_symbol="get_order")
        closer_other_symbol = finding(line_start=49, enclosing_symbol="other")
        self.assertLess(
            match_priority(target, same_symbol),
            match_priority(target, closer_other_symbol),
        )

    def test_shorter_line_distance_wins_within_same_symbol_class(self):
        target = finding(line_start=48, enclosing_symbol="")
        near = finding(line_start=49, enclosing_symbol="")
        far = finding(line_start=53, enclosing_symbol="")
        self.assertLess(match_priority(target, near), match_priority(target, far))


class SeverityTests(SimpleTestCase):
    def test_max_severity_takes_the_worst(self):
        # Phase 1 tech debt: Bandit B608 normalizes to LOW while Semgrep says
        # HIGH — the merged finding must keep HIGH.
        self.assertEqual(max_severity("LOW", "HIGH"), "HIGH")
        self.assertEqual(max_severity("MEDIUM", "CRITICAL", "LOW"), "CRITICAL")
        self.assertEqual(max_severity("INFO", "INFO"), "INFO")

    def test_max_severity_with_no_input_is_info(self):
        self.assertEqual(max_severity(), "INFO")

    def test_severity_rank_orders_critical_first(self):
        self.assertLess(severity_rank("CRITICAL"), severity_rank("HIGH"))
        self.assertLess(severity_rank("HIGH"), severity_rank("LOW"))
        self.assertLess(severity_rank("LOW"), severity_rank("INFO"))


class StaticReconciliationTests(SimpleTestCase):
    """Cross-tool duplicates collapse; distinct rules from one tool do not."""

    def test_bandit_and_semgrep_on_the_same_sink_collapse(self):
        bandit = finding(
            tool="bandit",
            raw_rule_id="B608",
            severity="LOW",
            explanation="Bandit explanation",
        )
        semgrep = finding(tool="semgrep", raw_rule_id=SEMGREP_RULE, severity="HIGH")

        kept, collapsed = reconcile_static_findings([bandit, semgrep])

        self.assertEqual(collapsed, 1)
        self.assertEqual(len(kept), 1)
        merged = kept[0]
        self.assertEqual(merged.severity, "HIGH")  # loudest wins
        self.assertEqual(merged.tool, "bandit+semgrep")
        self.assertEqual(merged.raw_rule_id, f"B608|{SEMGREP_RULE}")
        self.assertIn("Bandit explanation", merged.explanation)
        self.assertIn("Static explanation", merged.explanation)

    def test_same_tool_different_rules_do_not_collapse(self):
        first = finding(tool="bandit", raw_rule_id="B608")
        second = finding(tool="bandit", raw_rule_id="B610")
        kept, collapsed = reconcile_static_findings([first, second])
        self.assertEqual(collapsed, 0)
        self.assertEqual(len(kept), 2)

    def test_same_tool_same_rule_duplicate_collapses(self):
        kept, collapsed = reconcile_static_findings([finding(), finding()])
        self.assertEqual(collapsed, 1)
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0].tool, "semgrep")  # de-duplicated, not doubled

    def test_incompatible_cwe_is_not_collapsed(self):
        kept, collapsed = reconcile_static_findings(
            [finding(), finding(cwe_id="CWE-327", tool="bandit")]
        )
        self.assertEqual(collapsed, 0)
        self.assertEqual(len(kept), 2)

    def test_far_apart_findings_are_not_collapsed(self):
        kept, collapsed = reconcile_static_findings(
            [
                finding(enclosing_symbol="", line_start=10),
                finding(enclosing_symbol="", line_start=80, tool="bandit"),
            ]
        )
        self.assertEqual(collapsed, 0)
        self.assertEqual(len(kept), 2)

    def test_reconciliation_is_deterministic_for_input_order(self):
        bandit = finding(tool="bandit", raw_rule_id="B608", severity="LOW")
        semgrep = finding(tool="semgrep", severity="HIGH")
        forward, _ = reconcile_static_findings([bandit, semgrep])
        reverse, _ = reconcile_static_findings([semgrep, bandit])
        self.assertEqual(forward[0].severity, reverse[0].severity)
        self.assertEqual(forward[0].tool, "bandit+semgrep")
        self.assertEqual(reverse[0].tool, "semgrep+bandit")


class MergeTests(SimpleTestCase):
    """Tagging + confidence matrix (guide §2.3)."""

    def test_ai_only_finding_stays_pending_proof(self):
        report = merge_findings([ai_finding(line_start=10)], [])

        self.assertEqual(report.total, 1)
        self.assertEqual(report.ai_only, 1)
        self.assertEqual(report.both, 0)
        self.assertEqual(report.static_only, 0)
        result = report.findings[0]
        self.assertEqual(result.source, "ai")
        self.assertEqual(result.confidence, "pending_proof")

    def test_static_only_finding_is_high_confidence(self):
        report = merge_findings([], [finding()])

        self.assertEqual(report.static_only, 1)
        result = report.findings[0]
        self.assertEqual(result.source, "static")
        self.assertEqual(result.confidence, "high")

    def test_corroborated_finding_is_both_and_high(self):
        # Acceptance criterion: AI 4 lines above Semgrep, compatible CWE.
        report = merge_findings(
            [ai_finding(line_start=44, enclosing_symbol="")],
            [finding(line_start=48, enclosing_symbol="")],
        )

        self.assertEqual(report.total, 1)
        self.assertEqual(report.both, 1)
        result = report.findings[0]
        self.assertEqual(result.source, "both")
        self.assertEqual(result.confidence, "high")
        self.assertIn("ai", result.tool)
        self.assertIn("semgrep", result.tool)

    def test_merged_finding_keeps_static_location_and_ai_hypothesis(self):
        report = merge_findings(
            [ai_finding(line_start=44, line_end=46, severity="CRITICAL")],
            [finding(line_start=48, line_end=48, severity="HIGH")],
        )
        result = report.findings[0]
        self.assertEqual(result.line_start, 48)  # deterministic analyzer anchor
        self.assertEqual(result.line_end, 48)
        self.assertEqual(result.severity, "CRITICAL")  # max of the pair
        self.assertEqual(result.exploit_hypothesis, "order_id is concatenated into SQL")
        self.assertEqual(result.cwe_id, "CWE-89")
        self.assertEqual(result.enclosing_symbol, "get_order")

    def test_distinct_injection_classes_are_not_corroborated(self):
        """Audit regression: an XSS used to be swallowed by the function's SQLi."""
        report = merge_findings(
            [ai_finding(cwe_id="CWE-79", title="Reflected XSS in get_order")],
            [finding(cwe_id="CWE-89")],
        )

        self.assertEqual(report.both, 0)
        self.assertEqual(report.ai_only, 1)
        self.assertEqual(report.static_only, 1)
        self.assertEqual(report.total, 2)
        self.assertEqual(
            sorted(result.cwe_id for result in report.findings),
            ["CWE-79", "CWE-89"],
        )

    def test_merged_explanation_keeps_both_signals(self):
        report = merge_findings(
            [ai_finding(explanation="AI explanation")],
            [finding(explanation="Static explanation")],
        )
        self.assertIn("Static explanation", report.findings[0].explanation)
        self.assertIn("AI explanation", report.findings[0].explanation)

    def test_missing_explanation_is_filled_from_the_partner(self):
        report = merge_findings(
            [],
            [
                finding(explanation="", tool="bandit", raw_rule_id="B608"),
                finding(explanation="Semgrep explanation", severity="HIGH"),
            ],
        )
        self.assertEqual(report.findings[0].explanation, "Semgrep explanation")

    def test_duplicate_static_findings_are_counted_once(self):
        report = merge_findings(
            [],
            [
                finding(tool="bandit", raw_rule_id="B608", severity="LOW"),
                finding(tool="semgrep", severity="HIGH"),
            ],
        )
        self.assertEqual(report.total, 1)
        self.assertEqual(report.static_collapsed, 1)
        self.assertEqual(report.static_only, 1)

    def test_ai_matches_only_the_best_static_partner(self):
        # Two distinct Bandit rules near one AI finding: one pairing, one leftover.
        report = merge_findings(
            [ai_finding(line_start=48)],
            [
                finding(line_start=48, tool="bandit", raw_rule_id="B608"),
                finding(line_start=50, tool="bandit", raw_rule_id="B610"),
            ],
        )
        self.assertEqual(report.both, 1)
        self.assertEqual(report.static_only, 1)
        self.assertEqual(report.ai_only, 0)
        sources = sorted(result.source for result in report.findings)
        self.assertEqual(sources, ["both", "static"])

    def test_one_static_finding_corroborates_only_one_ai_finding(self):
        report = merge_findings(
            [ai_finding(line_start=47), ai_finding(line_start=49)],
            [finding(line_start=48)],
        )
        self.assertEqual(report.both, 1)
        self.assertEqual(report.ai_only, 1)

    def test_no_findings_produces_empty_report(self):
        report = merge_findings([], [])
        self.assertEqual(report.total, 0)
        self.assertEqual(report.both, 0)
        self.assertEqual(report.ai_only, 0)
        self.assertEqual(report.static_only, 0)

    def test_merge_is_deterministic(self):
        ai = [ai_finding(line_start=44, enclosing_symbol="")]
        static = [finding(line_start=48, enclosing_symbol="")]
        first = merge_findings(ai, static)
        second = merge_findings(ai, static)
        self.assertEqual(
            (first.total, first.both, first.ai_only, first.static_only),
            (second.total, second.both, second.ai_only, second.static_only),
        )
        self.assertEqual(first.findings[0].line_start, second.findings[0].line_start)
