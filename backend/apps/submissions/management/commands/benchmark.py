from django.core.management.base import BaseCommand
from apps.submissions.benchmark import run_benchmark_suite


class Command(BaseCommand):
    help = "Run the Phase 6 OWASP/CWE labeled benchmark evaluation suite"

    def add_arguments(self, parser):
        parser.add_argument(
            "--json",
            action="store_true",
            help="Output benchmark results in JSON format",
        )

    def handle(self, *args, **options):
        self.stdout.write(self.style.NOTICE("Running Phase 6 OWASP/CWE Benchmark Suite..."))
        res = run_benchmark_suite(verbose=True)

        if options["json"]:
            import json
            data = {
                "total_samples": res.total_samples,
                "recall": res.recall,
                "false_positive_rate": res.false_positive_rate,
                "precision": res.precision,
                "f1_score": res.f1_score,
                "p95_latency_sec": res.p95_latency_sec,
                "patch_verification_rate": res.patch_verification_rate,
                "all_targets_met": res.all_targets_met,
            }
            self.stdout.write(json.dumps(data, indent=2))
            return

        self.stdout.write("=" * 70)
        self.stdout.write(f"Total Samples    : {res.total_samples}")
        self.stdout.write(f"Recall           : {res.recall}% (target >= 85%)")
        self.stdout.write(f"FP Rate          : {res.false_positive_rate}% (target < 12%)")
        self.stdout.write(f"Precision        : {res.precision}%")
        self.stdout.write(f"F1 Score         : {res.f1_score}%")
        self.stdout.write(f"p95 Latency      : {res.p95_latency_sec}s (target <= 8s)")
        self.stdout.write(f"Patch Verif Rate : {res.patch_verification_rate}% (target >= 75%)")
        self.stdout.write("=" * 70)

        if res.all_targets_met:
            self.stdout.write(self.style.SUCCESS("All Phase 6 quality benchmark targets met!"))
        else:
            self.stdout.write(self.style.ERROR("Benchmark targets not met."))
