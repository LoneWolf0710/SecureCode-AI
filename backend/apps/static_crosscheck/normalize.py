"""Normalizer: raw tool JSON -> NormalizedFinding dicts (guide §2.1).

Every producer (Bandit, Semgrep, ESLint, gosec, and later the AI layer)
emits this canonical shape before the merge engine sees anything.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field

from .taxonomy import map_rule_to_cwe, owasp_for_cwe

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

BANDIT_CONFIDENCE_SEVERITY = {
    # (confidence, impact) -> normalized severity
    ("HIGH", "HIGH"): "CRITICAL",
    ("HIGH", "MEDIUM"): "HIGH",
    ("HIGH", "LOW"): "MEDIUM",
    ("MEDIUM", "HIGH"): "HIGH",
    ("MEDIUM", "MEDIUM"): "MEDIUM",
    ("MEDIUM", "LOW"): "LOW",
    ("LOW", "HIGH"): "MEDIUM",
    ("LOW", "MEDIUM"): "LOW",
    ("LOW", "LOW"): "INFO",
}

SEMGREP_SEVERITY = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",
    "CRITICAL": "CRITICAL",
}


@dataclass
class NormalizedFinding:
    finding_id: str
    cwe_id: str
    owasp_category: str
    title: str
    file_path: str
    line_start: int
    line_end: int
    enclosing_symbol: str
    snippet: str
    severity: str
    source: str  # ai | static | both
    confidence: str
    explanation: str
    exploit_hypothesis: str
    tool: str
    raw_rule_id: str

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def _new_id() -> str:
    return str(uuid.uuid4())


def normalize_bandit(raw: dict, symbols_by_file: dict | None = None) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for result in raw.get("results", []):
        rule_id = result.get("test_id", "")
        cwe = map_rule_to_cwe("bandit", rule_id)
        conf = (result.get("issue_confidence", "MEDIUM"), result.get("issue_impact", "MEDIUM"))
        severity = BANDIT_CONFIDENCE_SEVERITY.get(conf, "MEDIUM")
        line = int(result.get("line_number", 1))
        findings.append(
            NormalizedFinding(
                finding_id=_new_id(),
                cwe_id=cwe,
                owasp_category=owasp_for_cwe(cwe),
                title=result.get("issue_text", f"Bandit finding {rule_id}"),
                file_path=_clean_path(result.get("filename", "")),
                line_start=line,
                line_end=int(result.get("line_range", [line])[-1] or line),
                enclosing_symbol=_enclosing(symbols_by_file, result.get("filename", ""), line),
                snippet=_clean_snippet(result.get("code", "")),
                severity=severity,
                source="static",
                confidence="high",  # deterministic pattern (confidence matrix §2.3)
                explanation=result.get("issue_text", ""),
                exploit_hypothesis=_bandit_hypothesis(rule_id, cwe),
                tool="bandit",
                raw_rule_id=rule_id,
            )
        )
    return findings


def normalize_semgrep(raw: dict, symbols_by_file: dict | None = None) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for result in raw.get("results", []):
        check_id = _clean_check_id(result.get("check_id", ""))
        extra = result.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        cwe = str(meta.get("cwe", "")) or map_rule_to_cwe("semgrep", check_id)
        if "," in cwe:  # metadata sometimes lists several
            cwe = cwe.split(",")[0].strip()
        cwe = _normalize_cwe_token(cwe) or map_rule_to_cwe("semgrep", check_id)
        start = int(result.get("start", {}).get("line", 1))
        end = int(result.get("end", {}).get("line", start) or start)
        severity = SEMGREP_SEVERITY.get(str(extra.get("severity", "WARNING")).upper(), "MEDIUM")
        findings.append(
            NormalizedFinding(
                finding_id=_new_id(),
                cwe_id=cwe,
                owasp_category=str(meta.get("owasp", "")) or owasp_for_cwe(cwe),
                title=str(extra.get("message", check_id)).split("\n")[0][:255],
                file_path=_clean_path(result.get("path", "")),
                line_start=start,
                line_end=end,
                enclosing_symbol=_enclosing(symbols_by_file, result.get("path", ""), start),
                snippet=_clean_snippet(result.get("lines", "")),
                severity=severity,
                source="static",
                confidence="high",
                explanation=str(extra.get("message", "")),
                exploit_hypothesis=_generic_hypothesis(cwe, check_id),
                tool="semgrep",
                raw_rule_id=check_id,
            )
        )
    return findings


ESLINT_SEVERITY = {2: "MEDIUM", 1: "LOW"}


def normalize_eslint(raw: list | dict, symbols_by_file: dict | None = None) -> list[NormalizedFinding]:
    """ESLint JSON formatter output -> NormalizedFinding list.

    ESLint reports per file: `[{filePath, messages: [{ruleId, severity, message,
    line, endLine}]}]`. Only rules present in the taxonomy map are kept — pure
    style rules carry no CWE and would only add CWE-0 noise.
    """
    reports = raw if isinstance(raw, list) else raw.get("results", []) or []
    findings: list[NormalizedFinding] = []
    for report in reports:
        path = report.get("filePath") or report.get("path") or ""
        for message in report.get("messages", []):
            rule_id = message.get("ruleId") or ""
            if not rule_id:
                continue  # parse error, not a rule finding
            cwe = map_rule_to_cwe("eslint", rule_id)
            if cwe == "CWE-0":
                continue  # unmapped/style rule: not security signal
            start = int(message.get("line") or 1)
            end = int(message.get("endLine") or start)
            findings.append(
                NormalizedFinding(
                    finding_id=_new_id(),
                    cwe_id=cwe,
                    owasp_category=owasp_for_cwe(cwe),
                    title=str(message.get("message") or rule_id)[:255],
                    file_path=_clean_path(path),
                    line_start=start,
                    line_end=max(end, start),
                    enclosing_symbol=_enclosing(symbols_by_file, path, start),
                    snippet="",
                    severity=ESLINT_SEVERITY.get(int(message.get("severity", 1)), "LOW"),
                    source="static",
                    confidence="high",
                    explanation=str(message.get("message") or ""),
                    exploit_hypothesis=_generic_hypothesis(cwe, rule_id),
                    tool="eslint",
                    raw_rule_id=rule_id,
                )
            )
    return findings


_CWE_TOKEN = re.compile(r"CWE-\d+")


def _clean_check_id(check_id: str) -> str:
    """Local configs prefix check_id with the config path; strip to the bare rule id."""
    if "rules." in check_id:
        return check_id.rsplit("rules.", 1)[-1]
    return check_id


def _normalize_cwe_token(text: str) -> str:
    m = _CWE_TOKEN.search(text or "")
    return m.group(0) if m else ""


def _clean_path(path: str) -> str:
    # Tools report absolute paths (Bandit's temp dir, ESLint's filePath). Keep the
    # repo-relative tail so finding paths stay stable and comparable across tools.
    normalized = (path or "").replace("\\", "/")
    for marker in ("__virtualdir__/", "/repo/"):
        if marker in normalized:
            return normalized.split(marker, 1)[1]
    # ESLint hands back <workspace>/sub/dir/file.js; recover the submitted path by
    # dropping everything up to the last known source-file directory marker.
    return normalized.lstrip("./")


def _clean_snippet(snippet: str) -> str:
    return snippet.strip()[:2000]


def _enclosing(symbols_by_file: dict | None, file_path: str, line: int) -> str:
    if not symbols_by_file:
        return ""
    key = _clean_path(file_path)
    symbols = symbols_by_file.get(key) or symbols_by_file.get(file_path.rsplit("/", 1)[-1])
    if not symbols:
        return ""
    best_name, best_span = "", None
    for sym in symbols:
        start = sym["start_line"] if isinstance(sym, dict) else sym.start_line
        end = sym["end_line"] if isinstance(sym, dict) else sym.end_line
        name = sym["name"] if isinstance(sym, dict) else sym.name
        if start <= line <= end:
            span = end - start
            if best_span is None or span <= best_span:
                best_name, best_span = name, span
    return best_name


def _bandit_hypothesis(rule_id: str, cwe: str) -> str:
    return (
        f"Bandit rule {rule_id} flags a deterministic {cwe} pattern at this location; "
        "construct an input exercising the flagged sink to trigger the flaw."
    )


def _generic_hypothesis(cwe: str, rule_id: str) -> str:
    return (
        f"Rule {rule_id} flags a {cwe} pattern; supply an adversarial payload at "
        "the nearest untrusted input boundary to reach the flagged sink."
    )
