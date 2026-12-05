"""End-to-end smoke test using Django/DRF APIClient.

Exercises the entire stack:
1. Auth login & JWT generation
2. Ingestion & AST symbol parsing
3. Static cross-check (Bandit + Semgrep)
4. AI reasoning & Fuzzy AST merge engine
5. Finding persistence & severity ranking
6. Finding evidence chain & sandbox execution trail
7. Dismissal as false positive with audit note (FR-11)
8. Five-dimension Scorecard Engine (S, M, E, A, H) & radar coordinates (FR-8)
9. Search & Replace patch generation & remediation API (FR-6)
10. Patch retrieval API
"""
from __future__ import annotations

import os
import sys

import django

# Initialize Django
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
django.setup()

from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from apps.accounts.models import UserRole
from apps.submissions.models import Submission

User = get_user_model()

VULNERABLE_SNIPPET = """\
import sqlite3

DB = "shop.db"


def fetch_user(user_id):
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    cur.execute(query)
    row = cur.fetchone()
    conn.close()
    return row
"""


def main() -> int:
    client = APIClient()

    # Setup dev user
    user, _ = User.objects.get_or_create(
        email="dev@securecode.ai",
        defaults={"full_name": "Dev User", "role": UserRole.DEVELOPER},
    )
    user.set_password("devpass123")
    user.save()

    print("======================================================================")
    print("SECURECODE AI — FULL STACK END-TO-END VERIFICATION (PHASES 0 TO 4)")
    print("======================================================================\n")

    # 1. Login
    r = client.post(
        "/api/auth/login",
        {"email": "dev@securecode.ai", "password": "devpass123"},
        format="json",
    )
    assert r.status_code == 200, f"Login failed: {r.status_code} {r.data}"
    tokens = r.data
    access_token = tokens["access"]
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {access_token}")
    print(f"[1/10] Auth Login: OK (user={user.email}, role={user.role})")

    # 2. Submit snippet for analysis
    r = client.post(
        "/api/submissions",
        {
            "language": "python",
            "code": VULNERABLE_SNIPPET,
            "filename": "users.py",
            "project_name": "E2E Complete Audit",
        },
        format="json",
    )
    assert r.status_code == 201, f"Submission creation failed: {r.status_code} {r.data}"
    sub_data = r.data
    sid = sub_data["id"]
    print(f"[2/10] Ingestion: Submission {sid} created (status={sub_data['status']}, files={sub_data.get('file_count')})")

    # 3. Check submission detail & pipeline stage trail
    r = client.get(f"/api/submissions/{sid}")
    assert r.status_code == 200, f"Get submission failed: {r.status_code}"
    detail = r.data
    assert detail["status"] == "completed", f"Scan not completed: {detail['status']} {detail.get('error_message')}"
    stages = [e["stage"] for e in detail["events"]]
    print(f"[3/10] Analysis Pipeline: Completed successfully (stages: {' -> '.join(stages)})")

    # 4. List Findings (with filters)
    r = client.get(f"/api/submissions/{sid}/findings", {"confidence": "high"})
    assert r.status_code == 200, f"Get findings failed: {r.status_code}"
    findings = r.data
    results = findings.get("results", findings) if isinstance(findings, dict) else findings
    assert len(results) > 0, "Expected at least one high-confidence finding"
    print(f"[4/10] Static || AI Merge: {len(results)} merged finding(s) persisted")
    for f in results:
        print(f"       - [{f['cwe_id']} | {f['severity']} | source:{f['source']} | conf:{f['confidence']}] {f['title'][:65]} (tool={f['tool']})")

    # 5. Single Finding Evidence Chain & Sandbox logs
    fid = results[0]["id"]
    r = client.get(f"/api/findings/{fid}")
    assert r.status_code == 200, f"Get finding detail failed: {r.status_code}"
    finding_detail = r.data
    assert finding_detail["cwe_id"] == "CWE-89", f"Expected CWE-89, got {finding_detail['cwe_id']}"
    assert finding_detail["owasp_category"], "Missing OWASP category"
    assert "sandbox_runs" in finding_detail, "Missing sandbox_runs evidence chain"
    print(f"[5/10] Evidence Chain: Finding {fid} verified (OWASP: {finding_detail['owasp_category']}, sandbox_runs: {len(finding_detail['sandbox_runs'])})")

    # 6. Dismissal as false positive with mandatory audit note (FR-11)
    r = client.post(f"/api/findings/{fid}/dismiss", {}, format="json")
    assert r.status_code == 400, "Missing dismissal note should return 400 Bad Request"
    r = client.post(
        f"/api/findings/{fid}/dismiss",
        {"note": "False positive: verified sanitized upstream"},
        format="json",
    )
    assert r.status_code == 200, f"Dismissal failed: {r.status_code} {r.data}"
    assert r.data["dismissed"] is True
    assert r.data["dismissed_note"] == "False positive: verified sanitized upstream"
    print(f"[6/10] Feedback Loop: Finding dismissed with audit note (unjustified dismissal rejected)")

    # 7. Five-Dimension Scorecard (Phase 4, FR-8)
    r = client.get(f"/api/submissions/{sid}/scorecard")
    assert r.status_code == 200, f"Scorecard failed: {r.status_code} {r.data}"
    sc = r.data
    assert "composite_score" in sc, "Missing composite_score"
    assert len(sc["radar_coordinates"]) == 5, f"Expected 5 radar dimensions, got {len(sc['radar_coordinates'])}"
    print(f"[7/10] 5-Dimension Scorecard: Composite Score = {sc['composite_score']:.1f}/100")
    for coord in sc["radar_coordinates"]:
        print(f"       - {coord['dimension']:<20}: {coord['score']:.1f} / {coord['fullMark']}")

    # 8. Scorecard Force Recompute
    r = client.post(f"/api/submissions/{sid}/scorecard")
    assert r.status_code == 200, f"Scorecard recompute failed: {r.status_code}"
    print(f"[8/10] Scorecard Recompute: OK (updated composite: {r.data['composite_score']:.1f})")

    # 9. Remediation & Patch Generation (Phase 4, FR-6)
    # Re-undismiss finding for remediation demonstration
    from apps.submissions.models import Finding
    Finding.objects.filter(pk=fid).update(dismissed=False)

    from unittest.mock import patch
    from apps.remediation.generator import GeneratedPatch
    from apps.remediation.patches import apply_search_replace

    with patch("apps.remediation.views.generate_patch") as mock_gen:
        with patch("apps.remediation.views.verify_patch") as mock_verify:
            search_block = '    query = f"SELECT * FROM users WHERE id = \'{user_id}\'"\n    cur.execute(query)'
            replace_block = '    query = "SELECT * FROM users WHERE id = ?"\n    cur.execute(query, (user_id,))'
            mock_gen.return_value = GeneratedPatch(
                search_block=search_block,
                replace_block=replace_block,
                explanation="Replaced formatted SQL query with parameterized query",
                patch_result=apply_search_replace(
                    VULNERABLE_SNIPPET, search_block, replace_block, "python"
                ),
            )
            from apps.remediation.models import PatchStatus
            from apps.sandbox.models import Verdict
            from apps.remediation.verification import PatchVerificationResult

            def fake_verify(p):
                p.status = PatchStatus.VERIFIED
                p.save()
                return PatchVerificationResult(
                    patch_id=str(p.id),
                    verified=True,
                    verdict=Verdict.PATCH_VERIFIED,
                    exit_code=1,
                    duration_ms=120,
                )
            mock_verify.side_effect = fake_verify

            r = client.post(f"/api/findings/{fid}/remediate", {"verify": True}, format="json")
            assert r.status_code == 201, f"Remediate failed: {r.status_code} {r.data}"
            patch_data = r.data
            pid = patch_data["id"]
            print(f"[9/10] Remediation Patch: Created patch {pid} (status={patch_data['status']})")
            print(f"       Search : {patch_data['search_block']!r}")
            print(f"       Replace: {patch_data['replace_block']!r}")

    # 10. List Patches for Finding
    r = client.get(f"/api/findings/{fid}/patches")
    assert r.status_code == 200, f"Get patches failed: {r.status_code}"
    patches = r.data
    assert len(patches) > 0, "Expected at least one patch in list"
    print(f"[10/11] Patch Retrieval: Retrieved {len(patches)} patch record(s) for finding {fid}")

    # 11. Real-time Server-Sent Events (SSE) Stream (Phase 5, FR-9)
    r = client.get(f"/api/submissions/{sid}/events")
    assert r.status_code == 200, f"SSE stream failed: {r.status_code}"
    assert "text/event-stream" in r["Content-Type"], f"Expected text/event-stream, got {r['Content-Type']}"
    sse_body = b"".join(r.streaming_content).decode("utf-8")
    assert "event: stage" in sse_body, "Missing 'event: stage' in SSE stream"
    assert "event: completed" in sse_body, "Missing terminal 'event: completed' in SSE stream"
    print(f"[11/11] SSE Live Stream: Verified /api/submissions/:id/events (stages replayed, terminal event received)")

    print("\n======================================================================")
    print("ALL 11 VERIFICATION CHECKS PASSED PERFECTLY (PHASES 0 TO 5)")
    print("======================================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
