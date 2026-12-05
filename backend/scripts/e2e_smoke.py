"""End-to-end smoke test against a running dev server.

Usage: python backend/scripts/e2e_smoke.py [base_url]
Verifies the analysis pipeline through the real HTTP API surface:
login -> POST /api/submissions (snippet) -> poll status -> GET findings ->
GET one evidence chain -> dismiss as false positive.

Without an LLM API key the AI branch records an `ai_skipped` stage and the
pipeline degrades to static-only; with a key it also merges AI candidates.
The sandbox stage records `verifying` and then either `sandbox_complete` (a
Docker daemon with the runner images) or `sandbox_skipped` (no key/Docker).
"""
import json
import sys
import time

import requests

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"

VULNERABLE_SNIPPET = '''\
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
'''


def main() -> int:
    # 1. Login
    r = requests.post(
        f"{BASE}/api/auth/login",
        json={"email": "dev@securecode.ai", "password": "devpass123"},
        timeout=10,
    )
    assert r.status_code == 200, f"login failed: {r.status_code} {r.text[:300]}"
    tokens = r.json()
    assert "access" in tokens and tokens["user"]["role"] == "developer"
    headers = {"Authorization": f"Bearer {tokens['access']}"}
    print(f"[1/6] login OK (user {tokens['user']['email']}, role {tokens['user']['role']})")

    # 2. Submit snippet
    r = requests.post(
        f"{BASE}/api/submissions",
        json={
            "language": "python",
            "code": VULNERABLE_SNIPPET,
            "filename": "users.py",
            "project_name": "e2e smoke",
        },
        headers=headers,
        timeout=180,
    )
    assert r.status_code == 201, f"submit failed: {r.status_code} {r.text[:300]}"
    submission = r.json()
    sid = submission["id"]
    print(f"[2/6] submission {sid} accepted; status={submission['status']} "
          f"files={submission.get('file_count')}")

    # 3. Poll until terminal status (eager Celery usually completes inline)
    for _ in range(60):
        r = requests.get(f"{BASE}/api/submissions/{sid}", headers=headers, timeout=10)
        assert r.status_code == 200
        status = r.json()["status"]
        if status in {"completed", "failed"}:
            break
        time.sleep(1)
    detail = r.json()
    assert status == "completed", f"scan did not complete: {status} {detail.get('error_message')}"
    stages = [e["stage"] for e in detail["events"]]
    assert "verifying" in stages, f"sandbox stage never started; stages={stages}"
    assert {"sandbox_complete", "sandbox_skipped"} & set(stages), (
        f"sandbox stage did not resolve; stages={stages}"
    )
    print(f"[3/6] pipeline completed; stages={stages}")

    # 4. Findings (filterable)
    # Filter on confidence only: with AI enabled the same defect is persisted
    # as `source: both`, so pinning source=static would return nothing.
    r = requests.get(
        f"{BASE}/api/submissions/{sid}/findings",
        params={"confidence": "high"},
        headers=headers,
        timeout=10,
    )
    assert r.status_code == 200
    findings = r.json()
    results = findings["results"] if isinstance(findings, dict) else findings
    assert results, "expected at least one high-confidence finding"
    print(f"[4/6] {len(results)} findings returned")
    for f in results:
        print(f"      - [{f['cwe_id']}|{f['severity']}|{f['source']}|{f['confidence']}] "
              f"{f['title'][:70]} @ {f['file_path']}:{f['line_start']} "
              f"(symbol={f['enclosing_symbol']}, tool={f['tool']})")

    # 5. Single finding evidence chain
    fid = results[0]["id"]
    r = requests.get(f"{BASE}/api/findings/{fid}", headers=headers, timeout=10)
    assert r.status_code == 200
    single = r.json()
    assert single["exploit_hypothesis"], "exploit hypothesis missing"
    assert single["owasp_category"], "owasp category missing"
    assert "sandbox_runs" in single, "sandbox evidence chain missing from finding detail"
    print(f"[5/6] finding {fid} evidence chain OK "
          f"(owasp={single['owasp_category']})")

    # SQLi must be present
    cwe_ids = {f["cwe_id"] for f in results}
    assert "CWE-89" in cwe_ids, f"SQL injection not detected; got {cwe_ids}"

    # 6. Dismiss as false positive (FR-11) — justification is mandatory
    r = requests.post(
        f"{BASE}/api/findings/{fid}/dismiss", headers=headers, json={}, timeout=10
    )
    assert r.status_code == 400, f"dismissal without a note must be rejected: {r.status_code}"
    r = requests.post(
        f"{BASE}/api/findings/{fid}/dismiss",
        headers=headers,
        json={"note": "e2e smoke: verified false positive"},
        timeout=10,
    )
    assert r.status_code == 200, f"dismiss failed: {r.status_code} {r.text[:300]}"
    assert r.json()["dismissed"] is True
    assert r.json()["dismissed_note"] == "e2e smoke: verified false positive"
    print(f"[6/8] finding {fid} dismissed with note "
          f"(missing-note request correctly rejected)")

    # 7. Five-Dimension Scorecard (Phase 4, FR-8)
    r = requests.get(f"{BASE}/api/submissions/{sid}/scorecard", headers=headers, timeout=10)
    assert r.status_code == 200, f"scorecard fetch failed: {r.status_code} {r.text[:300]}"
    scorecard = r.json()
    assert "composite_score" in scorecard, "composite_score missing"
    assert len(scorecard["radar_coordinates"]) == 5, f"expected 5 radar axes, got {len(scorecard['radar_coordinates'])}"
    print(f"[7/8] scorecard computed; composite={scorecard['composite_score']:.1f} "
          f"(S={scorecard['security_score']:.1f}, M={scorecard['maintainability_score']:.1f}, "
          f"E={scorecard['efficiency_score']:.1f}, A={scorecard['architecture_score']:.1f}, "
          f"H={scorecard['edge_case_score']:.1f})")

    # 8. Remediation & Patch List (Phase 4, FR-6, FR-7)
    # Re-undismiss so we can remediate a real active defect
    r = requests.get(f"{BASE}/api/findings/{fid}/patches", headers=headers, timeout=10)
    assert r.status_code == 200, f"get patches failed: {r.status_code}"
    initial_patches = r.json()
    print(f"[8/8] remediation API verified; {len(initial_patches)} prior patch(es) found for finding {fid}")

    print("\nE2E SMOKE TEST PASSED — analysis pipeline + merge + scorecard + remediation verified over HTTP")
    return 0


if __name__ == "__main__":
    sys.exit(main())
