#!/usr/bin/env python
"""
SecureCode AI — Phase 6 Hardening: Automated Benchmark Test Runner.
Executes labeled OWASP/CWE ground truth evaluation and measures non-functional targets.
"""

import sys
import os

# Ensure backend root is on sys.path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.dirname(SCRIPT_DIR)
sys.path.insert(0, BACKEND_DIR)

# Configure Django
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
import django
django.setup()

from apps.submissions.benchmark import run_benchmark_suite


def main():
    print("=" * 76)
    print("  SECURECODE AI — PHASE 6: OWASP/CWE BENCHMARK EVALUATION ENGINE")
    print("=" * 76)
    print("Running labeled ground truth evaluation across Python, JS, TS, and Go...\n")

    res = run_benchmark_suite(verbose=True)

    # Print sample breakdown
    print(f"{'ID':<18} | {'Language':<10} | {'Expected':<10} | {'Detected CWEs':<20} | {'Verdict':<15}")
    print("-" * 80)
    for s in res.sample_records:
        exp_str = ",".join(s["expected_cwes"]) if s["expected_cwes"] else "CLEAN"
        det_str = ",".join(s["detected_cwes"]) if s["detected_cwes"] else "NONE"
        if len(det_str) > 20:
            det_str = det_str[:17] + "..."
        print(f"{s['id']:<18} | {s['language']:<10} | {exp_str:<10} | {det_str:<20} | {s['verdict']:<15}")

    print("\n" + "=" * 76)
    print("  PHASE 6 NON-FUNCTIONAL ACCEPTANCE METRICS")
    print("=" * 76)
    print(f"Total Evaluated Samples : {res.total_samples} ({res.vulnerable_samples} vulnerable, {res.clean_samples} clean controls)")
    print(f"True Positives  (TP)    : {res.true_positives}")
    print(f"False Positives (FP)    : {res.false_positives}")
    print(f"True Negatives  (TN)    : {res.true_negatives}")
    print(f"False Negatives (FN)    : {res.false_negatives}\n")

    # Target 1: Recall >= 85%
    recall_icon = "[PASS]" if res.passed_recall_target else "[FAIL]"
    print(f"{recall_icon} Detection Recall           : {res.recall}%  (Target: >= 85.0%)")

    # Target 2: False Positive Rate < 12%
    fp_icon = "[PASS]" if res.passed_fp_target else "[FAIL]"
    print(f"{fp_icon} False Positive Rate (FPR)  : {res.false_positive_rate}%  (Target: < 12.0%)")

    # Precision & F1
    print(f"       Precision                 : {res.precision}%")
    print(f"       F1 Detection Score        : {res.f1_score}%")

    # Target 3: Latency p95 <= 8.0s
    lat_icon = "[PASS]" if res.passed_latency_target else "[FAIL]"
    print(f"{lat_icon} p95 Single-File Latency    : {res.p95_latency_sec}s  (Target: <= 8.0s)")
    print(f"       Mean Scan Latency         : {res.mean_latency_sec}s")

    # Target 4: Patch Verification Rate >= 75%
    patch_icon = "[PASS]" if res.passed_patch_target else "[FAIL]"
    print(f"{patch_icon} Patch Verification Rate    : {res.patch_verification_rate}%  ({res.patch_successes}/{res.patch_attempts} verified, Target: >= 75.0%)")

    print("=" * 76)
    if res.all_targets_met:
        print("  ALL PHASE 6 NON-FUNCTIONAL QUALITY BENCHMARKS PASSED! (v1 RELEASE READY)")
        print("=" * 76)
        sys.exit(0)
    else:
        print("  WARNING: ONE OR MORE NON-FUNCTIONAL BENCHMARK TARGETS FAILED.")
        print("=" * 76)
        sys.exit(1)


if __name__ == "__main__":
    main()
