"""Live-LLM verification of Phase 3 harness generation (real provider).

Docker is not available on this host, so this exercises the half of the sandbox
stage that does not need a daemon: prompt construction, live completion, JSON
parse, and contract validation. Execution itself remains covered by the fake-Docker
unit tests plus the container suite that needs `SANDBOX_DOCKER_TESTS=1`.

Run: cd backend && python scripts/live_harness_check.py
"""
from __future__ import annotations

import os
import sys

import django

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
django.setup()

from apps.ai_reasoning.client import resolve_provider  # noqa: E402
from apps.sandbox.harness import (  # noqa: E402
    HarnessError,
    build_harness_prompt,
    generate_harness,
    validate_harness,
)
from apps.sandbox.runner import DockerSandboxExecutor, _runner_image  # noqa: E402
from apps.submissions.models import Finding  # noqa: E402

SOURCE = '''\
import sqlite3


def get_order(conn, order_id):
    cursor = conn.cursor()
    query = f"SELECT * FROM orders WHERE id = '{order_id}'"
    cursor.execute(query)
    return cursor.fetchall()
'''


class FrozenFinding:
    """Minimal stand-in for a Finding row (the prompt only reads attributes)."""

    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


def main() -> int:
    config = resolve_provider()
    if config is None:
        print("FAIL: no provider configured")
        return 1
    print(f"provider={config.provider} model={config.model}\n")

    finding = FrozenFinding(
        cwe_id="CWE-89",
        title="SQL injection via f-string query construction",
        file_path="orders.py",
        line_start=6,
        line_end=8,
        enclosing_symbol="get_order",
        explanation=(
            "order_id is interpolated directly into the SQL string, so a caller "
            "controlled value becomes part of the query."
        ),
        exploit_hypothesis=(
            "Passing \"1' OR '1'='1\" as order_id makes the WHERE clause always "
            "true, returning every row in the orders table."
        ),
    )

    print("prompt size:", len(build_harness_prompt(finding, SOURCE, "python")), "chars")
    print("generating harness (live)...\n")
    try:
        code = generate_harness(finding, SOURCE, "python")
    except HarnessError as exc:
        print(f"HarnessError: {exc}")
        return 1

    print(f"--- validated harness ({len(code)} chars) ---")
    print(code)
    print("--- end harness ---\n")

    # The validator must be idempotent over its own output.
    validate_harness({"harness_code": code}, "python")
    print("re-validation: OK")

    image = _runner_image("python")
    print(f"\nrunner image: {image}")
    present, detail = DockerSandboxExecutor().image_present(image)
    print(f"image present locally: {present}")
    if not present:
        print(f"  -> execution records sandbox_skipped ({detail})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
