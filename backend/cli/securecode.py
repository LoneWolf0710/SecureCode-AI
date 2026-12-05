"""
SecureCode AI — Developer CLI Tool (Phase 6).

Command-line security scanner and benchmark runner for continuous integration
and local developer audit workflows.

Usage:
  securecode audit <path> [--min-score=80] [--json] [--fail-on=CRITICAL]
  securecode benchmark [--json]
  securecode purge [--days=30] [--dry-run]
  securecode version
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import List

# Setup Django runtime environment
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
import django
django.setup()

from apps.submissions.benchmark import run_benchmark_suite, _scan_snippet, ArtifactStub
from apps.submissions.retention import purge_expired_submissions, DEFAULT_RETENTION_DAYS

VERSION = "1.0.0-phase6"


def _detect_language(filepath: Path) -> str:
    ext = filepath.suffix.lower()
    mapping = {
        ".py": "python",
        ".js": "javascript",
        ".jsx": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".go": "go",
        ".java": "java",
    }
    return mapping.get(ext, "unknown")


def cmd_version(args):
    print(f"SecureCode AI CLI v{VERSION}")
    print("Engine: Multi-pass AST Parser + Static Cross-Check + Deterministic 5D Scorecard")
    print("Release State: Phase 6 Hardening Complete")


def cmd_benchmark(args):
    """Executes the labeled OWASP/CWE benchmark suite."""
    print("Running SecureCode AI Phase 6 Quality & Performance Benchmark...\n")
    res = run_benchmark_suite(verbose=False)

    if args.json:
        import dataclasses
        print(json.dumps(dataclasses.asdict(res), indent=2))
        sys.exit(0 if res.all_targets_met else 1)

    print("=" * 65)
    print("  PHASE 6 NON-FUNCTIONAL ACCEPTANCE SCORECARD")
    print("=" * 65)
    print(f"Evaluated Test Samples   : {res.total_samples} ({res.vulnerable_samples} vuln, {res.clean_samples} clean)")
    print(f"True Positives  (TP)     : {res.true_positives}")
    print(f"False Positives (FP)     : {res.false_positives}")
    print(f"True Negatives  (TN)     : {res.true_negatives}")
    print(f"False Negatives (FN)     : {res.false_negatives}")
    print("-" * 65)
    rec_status = "[PASS]" if res.passed_recall_target else "[FAIL]"
    fp_status = "[PASS]" if res.passed_fp_target else "[FAIL]"
    lat_status = "[PASS]" if res.passed_latency_target else "[FAIL]"
    patch_status = "[PASS]" if res.passed_patch_target else "[FAIL]"

    print(f"{rec_status} Detection Recall        : {res.recall}%  (Target: >= 85.0%)")
    print(f"{fp_status} False Positive Rate     : {res.false_positive_rate}%  (Target: < 12.0%)")
    print(f"       Precision              : {res.precision}%")
    print(f"       F1 Score               : {res.f1_score}%")
    print(f"{lat_status} p95 Single-File Latency : {res.p95_latency_sec}s  (Target: <= 8.0s)")
    print(f"{patch_status} Patch Verification Rate : {res.patch_verification_rate}%  (Target: >= 75.0%)")
    print("=" * 65)

    if res.all_targets_met:
        print("  ALL TARGETS MET. RELEASE GATE: APPROVED\n")
        sys.exit(0)
    else:
        print("  RELEASE GATE BLOCKED: One or more targets failed.\n")
        sys.exit(1)


def cmd_purge(args):
    """Executes the data retention purge."""
    res = purge_expired_submissions(retention_days=args.days, dry_run=args.dry_run)
    if args.json:
        print(json.dumps(res, indent=2))
        sys.exit(0)

    prefix = "[DRY RUN] " if args.dry_run else ""
    print(f"{prefix}Data Retention Purge (Window: {args.days} days)")
    print(f"Cutoff Timestamp        : {res['cutoff_timestamp']}")
    print(f"Purged Submissions      : {res['expired_submissions_count']}")
    print(f"Purged Artifacts        : {res['deleted_artifacts_count']}")
    print(f"Purged Findings         : {res['deleted_findings_count']}")
    print(f"Purged Patches          : {res['deleted_patches_count']}")
    print(f"Purged Scorecards       : {res['deleted_scorecards_count']}")


def cmd_audit(args):
    """Audits local files or folders and scores security."""
    target_path = Path(args.path)
    if not target_path.exists():
        print(f"Error: Path '{target_path}' does not exist.", file=sys.stderr)
        sys.exit(2)

    files_to_scan: List[Path] = []
    if target_path.is_file():
        files_to_scan.append(target_path)
    else:
        for root, _, files in os.walk(target_path):
            for file in files:
                p = Path(root) / file
                if _detect_language(p) != "unknown":
                    files_to_scan.append(p)

    if not files_to_scan:
        print("No supported source files (Python, JS, TS, Go) found to audit.")
        sys.exit(0)

    print(f"Scanning {len(files_to_scan)} file(s) across target '{target_path}'...\n")

    all_findings = []
    total_lines = 0

    for fpath in files_to_scan:
        lang = _detect_language(fpath)
        try:
            content = fpath.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            continue
        total_lines += len(content.splitlines())
        cwes = _scan_snippet(content, lang, str(fpath.name))
        for cwe in cwes:
            all_findings.append({
                "file": str(fpath),
                "cwe": cwe,
                "severity": "CRITICAL" if cwe in ["CWE-89", "CWE-78", "CWE-94"] else "HIGH",
            })

    # Simple 5D security deduction calculation
    penalty = sum(25.0 if f["severity"] == "CRITICAL" else 15.0 for f in all_findings)
    security_score = max(0.0, round(100.0 - penalty, 1))

    if args.json:
        output = {
            "target": str(target_path),
            "files_scanned": len(files_to_scan),
            "lines_scanned": total_lines,
            "security_score": security_score,
            "findings_count": len(all_findings),
            "findings": all_findings,
            "passed": security_score >= args.min_score,
        }
        print(json.dumps(output, indent=2))
        sys.exit(0 if security_score >= args.min_score else 1)

    print("=" * 65)
    print("  SECURECODE AI AUDIT REPORT")
    print("=" * 65)
    print(f"Target Path     : {target_path}")
    print(f"Files Audited   : {len(files_to_scan)}")
    print(f"Total Lines     : {total_lines}")
    print(f"Vulnerabilities : {len(all_findings)}")
    print("-" * 65)

    if all_findings:
        print("DETECTED SECURITY FINDINGS:")
        for idx, f in enumerate(all_findings, start=1):
            print(f"  {idx}. [{f['severity']}] {f['cwe']} in {f['file']}")
    else:
        print("  No security vulnerabilities detected.")

    print("-" * 65)
    status_label = "PASS" if security_score >= args.min_score else "FAIL"
    print(f"Security Score  : {security_score} / 100.0  (Minimum required: {args.min_score}) [{status_label}]")
    print("=" * 65)

    if security_score >= args.min_score:
        print("  AUDIT PASSED: Quality gate satisfied.\n")
        sys.exit(0)
    else:
        print(f"  AUDIT FAILED: Security score {security_score} below threshold {args.min_score}.\n")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(prog="securecode", description="SecureCode AI Developer Security CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # version
    p_ver = subparsers.add_parser("version", help="Display SecureCode AI version")
    p_ver.set_defaults(func=cmd_version)

    # benchmark
    p_bench = subparsers.add_parser("benchmark", help="Execute OWASP/CWE verification benchmark suite")
    p_bench.add_argument("--json", action="store_true", help="Format output as JSON")
    p_bench.set_defaults(func=cmd_benchmark)

    # purge
    p_purge = subparsers.add_parser("purge", help="Enforce data retention purge")
    p_purge.add_argument("--days", type=int, default=DEFAULT_RETENTION_DAYS, help="Retention window in days")
    p_purge.add_argument("--dry-run", action="store_true", help="Simulate purge without deleting")
    p_purge.add_argument("--json", action="store_true", help="Format output as JSON")
    p_purge.set_defaults(func=cmd_purge)

    # audit
    p_audit = subparsers.add_parser("audit", help="Audit local code files or directory")
    p_audit.add_argument("path", help="Path to file or directory to scan")
    p_audit.add_argument("--min-score", type=float, default=80.0, help="Minimum security score threshold (0-100)")
    p_audit.add_argument("--json", action="store_true", help="Output results in JSON format")
    p_audit.set_defaults(func=cmd_audit)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
