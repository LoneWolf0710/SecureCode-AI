"""Prove the live-generated harness discriminates, without Docker.

Docker is unavailable on this host, so the container cannot run. This script
executes the *same* harness under the local pytest against two target variants:

  vuln -> must PASS  (exploit reproduces: all rows leak)
  safe -> must FAIL  (parameterized query: payload is inert)

That is the logical contract the sandbox verdict depends on. It substitutes the
path prefix so the harness can run outside /sandbox/work.

Run: cd backend && python scripts/live_harness_execute.py
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import django

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
django.setup()

from apps.ai_reasoning.client import resolve_provider  # noqa: E402
from apps.sandbox.harness import generate_harness  # noqa: E402

VULN = '''\
import sqlite3


def get_order(conn, order_id):
    cursor = conn.cursor()
    query = f"SELECT * FROM orders WHERE id = '{order_id}'"
    cursor.execute(query)
    return cursor.fetchall()
'''

SAFE = '''\
import sqlite3


def get_order(conn, order_id):
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM orders WHERE id = ?", (order_id,))
    return cursor.fetchall()
'''


class FrozenFinding:
    def __init__(self, **kw):
        self.__dict__.update(kw)


finding = FrozenFinding(
    cwe_id="CWE-89",
    title="SQL injection via f-string query construction",
    file_path="orders.py",
    line_start=6,
    line_end=8,
    enclosing_symbol="get_order",
    explanation="order_id is interpolated directly into the SQL string.",
    exploit_hypothesis='Passing "1\' OR \'1\'=\'1" returns every row.',
)

config = resolve_provider()
print(f"provider={config.provider} model={config.model}")
harness = generate_harness(finding, VULN, "python")
print(f"generated harness: {len(harness)} chars\n")

results = {}
with tempfile.TemporaryDirectory(dir=".") as tmp:
    root = Path(tmp)
    target = root / "orders.py"
    # as_posix(): the target path lands inside a Python string literal, so a
    # Windows path with backslashes would become escape sequences (\M, \S, ...).
    test_code = harness.replace("/sandbox/work/orders.py", target.resolve().as_posix())
    (root / "test_exploit.py").write_text(test_code, encoding="utf-8")
    for label, source in (("vuln", VULN), ("safe", SAFE)):
        target.write_text(source, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", str(root / "test_exploit.py"), "-q"],
            capture_output=True,
            text=True,
            cwd=root,
        )
        results[label] = proc.returncode
        print(f"{label:<5} pytest exit={proc.returncode}  "
              f"({'PASS' if proc.returncode == 0 else 'FAIL'})")
        tail = (proc.stdout or "").strip().splitlines()
        for line in tail[-4:]:
            print(f"      {line}")
    shutil.rmtree(root, ignore_errors=True)

print()
ok = results.get("vuln") == 0 and results.get("safe") != 0
print("verdict:", "DISCRIMINATES correctly (would be EXPLOIT_CONFIRMED)" if ok
      else "NOT DISCRIMINATING — harness does not isolate the exploit")
raise SystemExit(0 if ok else 1)
