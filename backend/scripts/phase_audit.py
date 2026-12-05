"""Direct probes of Phase 1 and Phase 2 acceptance behaviours.

Complements the test suite: exercises the real ingestion paths and the merge
matrix outside Django's test runner, then prints a pass/fail table.

Run: cd backend && python scripts/phase_audit.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import django

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
django.setup()

from apps.merge_engine.matcher import are_findings_equivalent  # noqa: E402
from apps.static_crosscheck.taxonomy import (  # noqa: E402
    is_cwe_compatible,
    map_rule_to_cwe,
    owasp_for_cwe,
)

results: list[tuple[str, bool, str]] = []


def check(name: str, fn) -> None:
    try:
        ok, detail = fn()
    except Exception as exc:  # noqa: BLE001
        ok, detail = False, f"{type(exc).__name__}: {exc}"
    results.append((name, ok, detail))


# --- Phase 1: taxonomy ------------------------------------------------------
check(
    "P1 taxonomy: bandit B608 -> CWE-89",
    lambda: (map_rule_to_cwe("bandit", "B608") == "CWE-89", map_rule_to_cwe("bandit", "B608")),
)
check(
    "P1 taxonomy: semgrep sqli rule -> CWE-89",
    lambda: (
        str(map_rule_to_cwe("semgrep", "python.lang.security.audit.sqli")) == "CWE-89",
        str(map_rule_to_cwe("semgrep", "python.lang.security.audit.sqli")),
    ),
)
check(
    "P1 taxonomy: CWE-89 -> OWASP A03",
    lambda: ("A03" in (owasp_for_cwe("CWE-89") or ""), owasp_for_cwe("CWE-89")),
)

# --- Phase 1: ingestion -----------------------------------------------------
VULN_PY = '''\
import sqlite3


def get_order(conn, order_id):
    cursor = conn.cursor()
    query = f"SELECT * FROM orders WHERE id = '{order_id}'"
    cursor.execute(query)
    return cursor.fetchall()
'''


def _ingest_snippet():
    from apps.submissions.ingestion import ingest_snippet
    from apps.submissions.models import Artifact, Submission

    from django.contrib.auth import get_user_model

    user, _ = get_user_model().objects.get_or_create(email="audit@example.com")
    sub = Submission.objects.create(user=user, source_type="snippet", language="python")
    ingest_snippet(sub, VULN_PY, "orders.py")
    artifact = Artifact.objects.filter(submission=sub).first()
    ok = artifact is not None and "def get_order" in artifact.content
    return ok, f"artifact={getattr(artifact, 'file_path', None)}"


check("P1 ingestion: snippet -> Artifact", _ingest_snippet)


def _ingest_zip():
    import zipfile

    from apps.submissions.ingestion import ingest_upload
    from apps.submissions.models import Submission

    from django.contrib.auth import get_user_model
    from django.core.files.uploadedfile import SimpleUploadedFile

    user, _ = get_user_model().objects.get_or_create(email="audit@example.com")
    sub = Submission.objects.create(user=user, source_type="upload", language="python")
    buf = Path(tempfile.mkdtemp(dir=".")) / "up.zip"
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("orders.py", VULN_PY)
    with open(buf, "rb") as fh:
        ingest_upload(sub, [SimpleUploadedFile("up.zip", fh.read())])
    count = sub.artifacts.count()
    return count >= 1, f"{count} artifact(s) from zip"


check("P1 ingestion: zip upload", _ingest_zip)


def _zip_slip():
    import zipfile

    from apps.submissions.ingestion import IngestionError, ingest_upload
    from apps.submissions.models import Submission

    from django.contrib.auth import get_user_model
    from django.core.files.uploadedfile import SimpleUploadedFile

    user, _ = get_user_model().objects.get_or_create(email="audit@example.com")
    sub = Submission.objects.create(user=user, source_type="upload", language="python")
    buf = Path(tempfile.mkdtemp(dir=".")) / "evil.zip"
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../escape.py", VULN_PY)
    data = buf.read_bytes()
    try:
        ingest_upload(sub, [SimpleUploadedFile("evil.zip", data)])
    except IngestionError as exc:
        return True, f"rejected: {exc}"
    return False, "zip-slip path was NOT rejected"


check("P1 ingestion: zip-slip rejected", _zip_slip)

# --- Phase 2: merge matcher matrix -----------------------------------------


def _f(**kw):
    defaults = dict(
        file_path="orders.py",
        cwe_id="CWE-89",
        line_start=10,
        line_end=10,
        enclosing_symbol="get_order",
    )
    defaults.update(kw)
    return type("F", (), defaults)()


check(
    "P2 matcher: same file+symbol, 4 lines apart, same CWE",
    lambda: (are_findings_equivalent(_f(), _f(line_start=14)), "expected True"),
)
# Distance only applies when the enclosing symbol is unknown on one side:
# a shared symbol is a positive match regardless of distance (guide §2.3).
check(
    "P2 matcher: 6 lines apart, no symbol -> not equivalent",
    lambda: (
        not are_findings_equivalent(
            _f(enclosing_symbol=""), _f(line_start=16, enclosing_symbol="")
        ),
        "expected False (>5 line window)",
    ),
)
check(
    "P2 matcher: 6 lines apart, SAME symbol -> equivalent (rule order)",
    lambda: (
        are_findings_equivalent(_f(), _f(line_start=16)),
        "same symbol short-circuits the window",
    ),
)
check(
    "P2 matcher: different symbols, 20 lines apart -> not equivalent",
    lambda: (
        not are_findings_equivalent(
            _f(), _f(line_start=30, enclosing_symbol="other_fn")
        ),
        "expected False",
    ),
)
check(
    "P2 matcher: different files -> not equivalent",
    lambda: (
        not are_findings_equivalent(_f(), _f(file_path="other.py")),
        "expected False",
    ),
)
check(
    "P2 matcher: CWE-89 vs CWE-79 on same line -> not equivalent",
    lambda: (
        not are_findings_equivalent(_f(), _f(cwe_id="CWE-79")),
        "sibling classes must not merge",
    ),
)
# The Session 3 fix excluded GENERIC ancestors from the *shared-parent* check;
# direct parent/child relations still count by design.
check(
    "P2 taxonomy: XSS (CWE-79) not corroborated by SQLi (CWE-89)",
    lambda: (
        not is_cwe_compatible("CWE-79", "CWE-89"),
        "sibling classes share only umbrella ancestors",
    ),
)
check(
    "P2 taxonomy: CWE-74 explicit parent still compatible with child",
    lambda: (
        is_cwe_compatible("CWE-89", "CWE-74"),
        "explicit parent link is intentional",
    ),
)
check(
    "P2 taxonomy: CWE-89 vs CWE-89 compatible",
    lambda: (is_cwe_compatible("CWE-89", "CWE-89"), "identity"),
)

# --- report -----------------------------------------------------------------
width = max(len(n) for n, _, _ in results) + 2
passed = 0
print()
for name, ok, detail in results:
    mark = "PASS" if ok else "FAIL"
    passed += ok
    print(f"[{mark}] {name:<{width}} {detail}")
print(f"\n{passed}/{len(results)} probes passed")
raise SystemExit(0 if passed == len(results) else 1)
