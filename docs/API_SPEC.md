# SecureCode AI — REST API Specification

Reference for client applications, CI/CD integrations, and the web dashboard.

---

## Base URL & Authentication

- Local Dev: `http://localhost:8000/api`
- Authentication scheme: `Authorization: Bearer <access_token>` (JWT via `djangorestframework-simplejwt`)
- Unauthenticated endpoints:
  - `POST /api/auth/login`

---

## 1. Authentication Endpoints

### `POST /api/auth/login`
Authenticate a user with email and password. Returns JWT tokens and user profile.

- **Request Body**:
  ```json
  {
    "email": "dev@securecode.ai",
    "password": "yourpassword"
  }
  ```
- **Response (200 OK)**:
  ```json
  {
    "access": "<jwt_access_token>",
    "refresh": "<jwt_refresh_token>",
    "user": {
      "id": "c1f7a0b3-...",
      "email": "dev@securecode.ai",
      "full_name": "Dev User",
      "role": "developer",
      "is_evaluator": false
    }
  }
  ```

### `GET /api/auth/me`
Retrieve the profile of the authenticated user.

- **Headers**: `Authorization: Bearer <token>`
- **Response (200 OK)**: User profile object.

---

## 2. Submissions Endpoints

### `POST /api/submissions`
Create a new submission for analysis. Accepts snippet JSON or multipart upload / git repo.

#### Variant A: Snippet Submission (`application/json`)
- **Request Body**:
  ```json
  {
    "language": "python",
    "code": "import os\nos.system(user_input)",
    "filename": "service.py",
    "project_name": "My Project"
  }
  ```

#### Variant B: Archive / File Upload (`multipart/form-data`)
- **Form Data**:
  - `file`: Source file or `.zip` archive (protected against Zip-Slip).
  - `project_name` (optional): Name of the project.

#### Variant C: Git Repository Clone (`multipart/form-data`)
- **Form Data**:
  - `repo_url`: Public Git repository URL (e.g. `https://github.com/org/repo.git`).
  - `project_name` (optional): Name of the project.

- **Response (201 Created)**:
  ```json
  {
    "id": "e8a719c2-...",
    "source_type": "snippet",
    "language": "python",
    "status": "completed",
    "stage": "completed",
    "project_name": "My Project",
    "file_count": 1,
    "created_at": "2026-10-28T12:00:00Z"
  }
  ```

### `GET /api/submissions`
List all submissions owned by the authenticated user.

- **Response (200 OK)**: Paginated array of submission objects.

### `GET /api/submissions/:id`
Retrieve metadata, captured source artifacts, AST symbol metrics, and pipeline stage transition events (`ScanEvent`).

---

## 3. Findings Endpoints

### `GET /api/submissions/:id/findings`
Retrieve normalized findings for a submission.

- **Query Parameters**:
  - `source`: Filter by source (`ai`, `static`, `both`).
  - `confidence`: Filter by confidence (`high`, `pending_proof`, `verified`, `low`).
  - `severity`: Filter by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`).
- **Response (200 OK)**: Array of findings ordered worst-first (CRITICAL $\rightarrow$ INFO), then file and line order.

### `GET /api/findings/:id`
Retrieve the full evidence chain for a single finding.

- **Response (200 OK)** includes:
  - Finding metadata (`cwe_id`, `owasp_category`, `file_path`, `line_start`, `line_end`, `enclosing_symbol`).
  - Analysis metadata (`source`, `confidence`, `severity`, `tool`, `raw_rule_id`).
  - Exploit hypothesis and detailed explanation.
  - Nested `sandbox_runs`:
    - `run_type`: `exploit_proof` | `patch_verify`
    - `verdict`: `EXPLOIT_CONFIRMED` | `EXPLOIT_FAILED` | `PATCH_VERIFIED` | `TIMEOUT` | `ERROR`
    - `test_harness_code`: Complete security unit test executed.
    - `exit_code`, `duration_ms`, `stdout_logs`, `stderr_logs`, and isolation parameters.

### `POST /api/findings/:id/dismiss`
Dismiss a finding as a false positive. Requires a mandatory audit justification note.

- **Request Body**:
  ```json
  {
    "note": "Sanitized upstream by custom middleware validator"
  }
  ```
- **Response (200 OK)**: Updated finding object with `dismissed: true`.

---

## 4. Remediation Endpoints (Phase 4)

### `POST /api/findings/:id/remediate`
Generate an exact search-and-replace remediation patch using specialized AI reasoning, validate AST syntax, and optionally verify neutralization in the isolated sandbox.

- **Request Body (optional)**:
  ```json
  {
    "verify": true
  }
  ```
- **Response (201 Created)**:
  ```json
  {
    "id": "e9821a0f-...",
    "finding_id": "018f2b3c-...",
    "cwe_id": "CWE-89",
    "finding_title": "SQL Injection",
    "target_file": "orders/views.py",
    "search_block": "query = f\"SELECT * FROM orders WHERE id = '{order_id}'\"\ncursor.execute(query)",
    "replace_block": "query = \"SELECT * FROM orders WHERE id = ?\"\ncursor.execute(query, (order_id,))",
    "explanation": "Used parameterized query to prevent SQL injection.",
    "status": "verified",
    "error_message": "",
    "sandbox_verdict": "PATCH_VERIFIED",
    "created_at": "2026-10-28T16:00:00Z"
  }
  ```

### `GET /api/findings/:id/patches`
Retrieve all remediation patches generated for a specific finding.

- **Response (200 OK)**: Array of patch objects.

---

## 5. Scorecard Endpoints (Phase 4)

### `GET /api/submissions/:id/scorecard`
Retrieve the deterministic 5-dimension scorecard for a submission. Accessible to the submission owner, evaluators (Hiring Managers, Educators), and staff.

- **Response (200 OK)**:
  ```json
  {
    "id": "7f0a9b1c-...",
    "submission_id": "e8a719c2-...",
    "composite_score": 87.4,
    "security_score": 85.0,
    "maintainability_score": 88.5,
    "efficiency_score": 90.0,
    "architecture_score": 95.0,
    "edge_case_score": 78.5,
    "radar_coordinates": [
      { "dimension": "Security", "score": 85.0, "fullMark": 100 },
      { "dimension": "Maintainability", "score": 88.5, "fullMark": 100 },
      { "dimension": "Efficiency", "score": 90.0, "fullMark": 100 },
      { "dimension": "Architecture", "score": 95.0, "fullMark": 100 },
      { "dimension": "Edge-Case Handling", "score": 78.5, "fullMark": 100 }
    ],
    "rubric_summary": { ... },
    "created_at": "2026-10-28T16:00:00Z",
    "updated_at": "2026-10-28T16:00:00Z"
  }
  ```

### `POST /api/submissions/:id/scorecard`
Force re-computation of the 5-dimension scorecard (e.g. after patch application or finding dismissal).

---

## 6. Real-Time Streaming (Phase 5)

- `GET /api/submissions/:id/events`: Server-Sent Events (SSE) streaming real-time stage transitions (`static_complete`, `ai_complete`, `sandbox_verifying`, `sandbox_complete`, etc.).
