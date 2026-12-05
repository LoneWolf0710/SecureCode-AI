# SecureCode AI — Architecture & Build Guide

This is the engineering reference for building the system: requirements, architecture, repo structure, database, API, phased build plan, and a full frontend design system. Treat it as the document you open when you sit down to actually write code.

---

## 1. Requirements

### 1.1 Functional requirements

| ID | Requirement | Module |
|---|---|---|
| FR-1 | Accept a code submission via web upload, raw snippet, or repo URL | Ingestion |
| FR-2 | Run an AI reasoning pass that parses source AST/symbols, proposing candidate findings (type, location, explanation, confidence, exploit hypothesis) | AI Reasoning |
| FR-3 | Run Semgrep, Bandit, and ESLint/gosec in parallel on the same submission, normalized to a common findings schema via a CWE taxonomy lookup table | Static Cross-Check |
| FR-4 | Merge AI and static findings using fuzzy AST window matching ($\pm 5$ lines); tag each as `ai_only`, `static_only`, or `both`, with a computed confidence level | Merge & Confidence Engine |
| FR-5 | For `ai_only` findings, generate an isolated security test harness (`pytest`/`jest`) and execute it in a containerized sandbox to verify the vulnerability | Sandbox Verification |
| FR-6 | Generate a search-and-replace patch for confirmed findings, preserving original code style and syntax structure | Patch Generator |
| FR-7 | Re-run the security test harness against the patched code inside the sandbox to prove the vulnerability is neutralized without breaking functionality | Sandbox Verification |
| FR-8 | Produce an objective 5-dimension scorecard: Security, Efficiency, Maintainability, Architecture, and Edge-Case Handling | Scorecard Engine |
| FR-9 | Expose real-time scan stages via Server-Sent Events (SSE) and results via REST API and web dashboard | Delivery |
| FR-10 | Role-based views: Developer / Security Lead (evidence trail & diffs) vs. Hiring Manager / Educator (audit scorecards & assessment benchmarks) | Dashboard |
| FR-11 | Let a user dismiss a finding as a false positive; persist that decision per-repo/hash | Feedback loop |

### 1.2 Non-functional requirements

| Category | Target |
|---|---|
| Latency | p95 scan $\le$ 8s for single-file, $\le$ 60s for a medium repository (under 50 files) |
| Detection quality | $\ge$ 85% recall on a labeled OWASP/CWE benchmark; $<$ 12% false-positive rate |
| Patch quality | $\ge$ 75% of generated patches pass sandbox verification and syntax checks on first attempt |
| Availability | $\ge$ 99.0% uptime |
| Security | Submitted code encrypted at rest; sandbox runs without network egress (`--network none`) and capped memory/CPU; automatic storage purge after retention window |
| Auditability | Every finding's confidence level, tool agreement trail, and sandbox execution logs are fully reconstructable |

### 1.3 Scope boundary (v1)

- **In (v1):** Python, JavaScript/TypeScript, Java — full pipeline (AI + static + merge + sandbox verification).
- **Out of v1 (explicitly):** The other 17+ languages from the broad problem statement, autonomous production PR merging without human review, live-production network DAST scanning, and microVM kernels (Docker is sufficient for v1; Firecracker/gVisor deferred to v2).

---

## 2. Core Schemas & Heuristics (The Engineering Contracts)

### 2.1 Unified Finding JSON Schema
All analysis tools (LLM reasoning, Semgrep, Bandit) must emit or be adapted to this canonical schema before touching the merge engine:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "NormalizedFinding",
  "type": "object",
  "properties": {
    "finding_id": { "type": "string", "format": "uuid" },
    "cwe_id": { "type": "string", "pattern": "^CWE-[0-9]+$" },
    "owasp_category": { "type": "string" },
    "title": { "type": "string" },
    "file_path": { "type": "string" },
    "line_start": { "type": "integer", "minimum": 1 },
    "line_end": { "type": "integer", "minimum": 1 },
    "enclosing_symbol": { "type": "string", "description": "Function or class name enclosing the finding" },
    "snippet": { "type": "string" },
    "severity": { "type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] },
    "source": { "type": "string", "enum": ["ai", "static", "both"] },
    "confidence": { "type": "string", "enum": ["high", "pending_proof", "verified", "low"] },
    "explanation": { "type": "string" },
    "exploit_hypothesis": { "type": "string", "description": "Mechanism and payload required to trigger flaw" }
  },
  "required": ["finding_id", "cwe_id", "file_path", "line_start", "severity", "source", "confidence"]
}
```

### 2.2 Taxonomy Mapping Table
Static tools emit proprietary rule IDs that must map to standardized CWEs before comparison:
- `Bandit: B608` $\rightarrow$ `CWE-89` (SQL Injection)
- `Bandit: B303` $\rightarrow$ `CWE-327` (Broken Cryptographic Algorithm)
- `Semgrep: python.lang.security.audit.sqli` $\rightarrow$ `CWE-89`
- `Semgrep: javascript.express.security.audit.xss` $\rightarrow$ `CWE-79` (Cross-Site Scripting)

*Implementation Note:* Maintain `apps/static_crosscheck/taxonomy_map.json` mapping rule strings to normalized CWE numbers.

### 2.3 Merge Engine Fuzzy Matching Heuristic
Static analyzers and LLMs rarely flag identical line numbers (e.g., Semgrep flags the database call on line 48, while the LLM flags the untrusted parameter concatenation on line 42).

```python
def are_findings_equivalent(finding_a, finding_b) -> bool:
    if finding_a.file_path != finding_b.file_path:
        return False
    
    # 1. CWE compatibility check (exact match or same CWE parent class)
    if not is_cwe_compatible(finding_a.cwe_id, finding_b.cwe_id):
        return False
        
    # 2. Scope match (same enclosing function/class)
    if finding_a.enclosing_symbol and finding_b.enclosing_symbol:
        if finding_a.enclosing_symbol == finding_b.enclosing_symbol:
            return True

    # 3. Fuzzy line proximity window (within +/- 5 lines)
    line_distance = abs(finding_a.line_start - finding_b.line_start)
    return line_distance <= 5
```

**Confidence Matrix:**
- **Both (AI + Static match):** Confidence = `high`. Promoted directly to confirmed findings.
- **Static Only:** Confidence = `high` (known deterministic pattern). Flagged for review.
- **AI Only:** Confidence = `pending_proof`. Sent to the Sandbox Verification Engine for proof.

### 2.4 Sandbox Verification Contract (Security Unit Test Model)
Rather than attempting black-box exploitation against isolated snippets without entrypoints, the system generates an executable **Security Test Harness**:

1. **Test Generation:** The LLM receives the vulnerability snippet + context and outputs an executable unit test (e.g., `test_vulnerability.py` using `pytest` or `test_vulnerability.js` using `jest`).
2. **Execution Protocol (Pre-patch):**
   * Run harness in Docker with `--network none`, `--cpus=1`, `--memory=512m`, and a 10-second timeout.
   * If the test triggers the exploit condition (e.g., asserts that unvalidated payload executes an injection or triggers an unhandled memory/logic flaw), the verdict is `EXPLOIT_CONFIRMED`. Finding status updates from `pending_proof` to `verified`.
3. **Execution Protocol (Post-patch):**
   * Apply patch to the target source.
   * Re-run the exact same security test harness in the container.
   * If the test now asserts that the malicious input is neutralized (e.g., sanitized, rejected, parameterized) and standard tests pass, the patch verdict is `PATCH_VERIFIED`.

---

## 3. Five-Dimension Scorecard Engine Specification

The problem statement demands an objective, multi-dimensional scorecard. To keep reviews objective, scores are calculated deterministically on a $0 - 100$ scale:

$$\text{Final Score} = \frac{S + E + M + A + H}{5}$$

| Dimension | Formula & Data Source | Metric Breakdown |
|---|---|---|
| **1. Security** ($S$) | $100 - \sum (\text{Confirmed Vulnerability Penalties})$ | Critical = $-25$ pts, High = $-15$ pts, Medium = $-8$ pts, Low = $-3$ pts. AI-only unproven findings do not penalize until confirmed. |
| **2. Maintainability** ($M$) | MI formula via `radon` (Python) or `lizard` (JS/Java) | Normalized Maintainability Index based on Halstead volume, Cyclomatic Complexity ($CC$), and line count. |
| **3. Efficiency** ($E$) | $100 - (\text{Complexity Penalties} + \text{Anti-pattern Penalties})$ | Functions with $CC > 15$ lose $5$ pts; detection of nested loops ($O(n^2)$), unindexed lookups, or unbuffered I/O deducts $10$ pts. |
| **4. Architecture** ($A$) | Modularity & Structural Analysis | Measured by average file size ($< 300$ lines), circular import checks, class coupling count, and separation of concerns (controller vs data layer). |
| **5. Edge-Case Handling** ($H$) | $\frac{\text{Guarded Inputs}}{\text{Total Entry Points}} \times 100$ | Ratio of public functions/routes that contain explicit null-checks, boundary validation, exception blocks, or type assertion guards. |

---

## 4. System Architecture

### 4.1 Data flow

```
Developer / CI/CD / Web UI
         │
         ▼
  API Gateway & Auth (Django REST Framework)
         │  [Returns Job UUID & SSE Stream Endpoint]
         ├───────────────────────────────┬─────────────────────────────────┐
         ▼                               ▼                                 │
  AI Reasoning Layer            Deterministic Cross-Check                  │
  (Tree-sitter symbol chunking, (Semgrep + Bandit + ESLint,                │
   Cloud LLM async via Celery)   JSON normalized via Celery)               │
         │                               │                                 │
         └───────────────┬───────────────┘                                 │
                         ▼                                                 ▼
             Merge & Confidence Engine                        SSE Live Status Stream
             (Fuzzy line window & CWE taxonomy map)           (/api/submissions/:id/events)
                         │
             ┌───────────┴───────────┐
             ▼                       ▼
      [Both / Static]            [AI-Only]
             │                       │
             │                       ▼
             │               Sandbox Verifier
             │               (Runs generated PyTest/Jest
             │                harness in Docker)
             │                       │
             ▼                       ▼
      Confirmed Findings  ◄──────────┘ (Exploit Confirmed?)
             │
             ├───────────────────────┐
             ▼                       ▼
      Scorecard Engine       Search/Replace Patch Generator
      (Security, Efficiency,         │
       Maintainability,              ▼
       Architecture, Edge)   Sandbox Verifier (Re-run harness)
             │                       │
             └───────────┬───────────┘
                         ▼
              PostgreSQL · React Dashboard
```

### 4.2 Patch Generation Mechanics: Search & Replace
Raw unified diffs generated by LLMs are brittle because line count numbers (`@@ -12,4 +12,6 @@`) often hallucinate and cause `git apply` to fail. SecureCode AI uses **Search & Replace Blocks**:

```json
{
  "target_file": "orders/views.py",
  "search_block": "query = f\"SELECT * FROM orders WHERE id = '{order_id}'\"\ncursor.execute(query)",
  "replace_block": "query = \"SELECT * FROM orders WHERE id = %s\"\ncursor.execute(query, (order_id,))",
  "explanation": "Replaced f-string SQL query with parameterized query to neutralize CWE-89."
}
```
The patch engine verifies that `search_block` exists verbatim in the file, replaces it, runs an AST syntax parse check, and passes it to the sandbox for re-verification.

---

## 5. Technology Stack

| Layer | Choice | Why |
|---|---|---|
| Backend / API | Python 3.11, Django + DRF | Clean ORM, battle-tested auth, direct integration with data/security libraries |
| Async task queue | Celery + Redis | Required for parallel LLM calls, static scans, and sandbox orchestration |
| Event streaming | Server-Sent Events (SSE) | Lightweight, single-direction HTTP streaming for real-time scan progress |
| Database | PostgreSQL | Relational integrity across submissions, normalized findings, and verification logs |
| Code parsing | Tree-sitter | Deterministic AST symbol extraction (classes, functions, line scopes) across Python, JS, and Java |
| AI reasoning & patches | Anthropic Claude 3.5 Sonnet or OpenAI GPT-4o API | High code-reasoning capabilities; structured JSON schema enforcement |
| Static analysis | Semgrep CLI, Bandit, ESLint | Industry-standard deterministic engines running in CLI-isolated mode |
| Sandbox runtime | Docker + Docker SDK for Python | Network-disabled containers (`--network none`), memory capped at 512MB, execution timeout 10s |
| Frontend | React 18, TypeScript, Tailwind CSS | High-density technical UI |
| Frontend visualization | Recharts | 5-axis Radar charts for the Scorecard and comparative benchmarks |

---

## 6. Repository Structure

```
Mini-Project/
├── backend/
│   ├── config/                    # Django settings, celery.py, urls.py, asgi.py
│   ├── apps/
│   │   ├── accounts/              # Auth, JWT, roles (Developer, Lead, Hiring, Educator)
│   │   ├── submissions/           # File upload, repo clone, Tree-sitter chunker
│   │   ├── ai_reasoning/          # Prompts, structured schema parser, candidate findings
│   │   ├── static_crosscheck/     # Semgrep/Bandit runners, taxonomy_map.json
│   │   ├── merge_engine/          # Fuzzy matcher (+/- 5 lines), confidence assigner
│   │   ├── sandbox/               # Docker container runner, PyTest/Jest harness builder
│   │   ├── remediation/           # Search & Replace patch engine
│   │   └── scorecard/             # 5-dimension deterministic formulas, radon/lizard bindings
│   ├── requirements.txt
│   ├── manage.py
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── ui/                # Buttons, cards, badges, modal primitives
│   │   │   ├── findings/          # Evidence trail, split-diff viewer, execution log drawer
│   │   │   ├── scorecard/         # 5-axis radar chart, dimension score breakdown cards
│   │   │   └── layout/            # Topbar, role switcher, active scan progress banner
│   │   ├── pages/
│   │   │   ├── Dashboard.tsx      # Submission list, summary metrics
│   │   │   ├── SubmissionDetail.tsx # Real-time scan pipeline, findings list & evidence panel
│   │   │   ├── AssessmentReport.tsx # Hiring manager / Educator evaluation scorecard
│   │   │   └── Settings.tsx       # API keys, ruleset configuration
│   │   ├── api/                   # Axios client + EventSource SSE listener
│   │   ├── tokens/                # Color, typography, spacing tokens
│   │   └── App.tsx
│   ├── package.json
│   └── Dockerfile
├── infra/
│   ├── docker-compose.yml         # Postgres, Redis, Django, Celery, React
│   └── sandbox-images/            # Pre-built base images (python-runner, node-runner, java-runner)
├── docs/
│   └── (architecture guide, API specs)
└── README.md
```

---

## 7. Database Schema

```
User
  id: UUID (PK)
  email: String (Unique)
  role: Enum (developer, security_lead, hiring_manager, educator)

Submission
  id: UUID (PK)
  user_id: FK(User)
  source_type: Enum (snippet, upload, repo)
  language: Enum (python, javascript, java)
  status: Enum (queued, analyzing, verifying, completed, failed)
  created_at: Timestamp

Finding
  id: UUID (PK)
  submission_id: FK(Submission)
  cwe_id: String (e.g., "CWE-89")
  owasp_category: String
  title: String
  severity: Enum (CRITICAL, HIGH, MEDIUM, LOW, INFO)
  source: Enum (ai, static, both)
  confidence: Enum (high, pending_proof, verified, low)
  file_path: String
  line_start: Integer
  line_end: Integer
  enclosing_symbol: String
  snippet: Text
  explanation: Text
  dismissed: Boolean (Default: false)

SandboxRun
  id: UUID (PK)
  finding_id: FK(Finding)
  run_type: Enum (exploit_proof, patch_verify)
  test_harness_code: Text
  verdict: Enum (EXPLOIT_CONFIRMED, EXPLOIT_FAILED, PATCH_VERIFIED, TIMEOUT, ERROR)
  stdout_logs: Text
  duration_ms: Integer

Patch
  id: UUID (PK)
  finding_id: FK(Finding)
  search_block: Text
  replace_block: Text
  status: Enum (drafted, verified, rejected)
  sandbox_run_id: FK(SandboxRun)

Scorecard
  id: UUID (PK)
  submission_id: FK(Submission) (OneToOne)
  security_score: Integer (0-100)
  efficiency_score: Integer (0-100)
  maintainability_score: Integer (0-100)
  architecture_score: Integer (0-100)
  edge_case_score: Integer (0-100)
  composite_score: Integer (0-100)
  rubric_summary: JSONB
```

---

## 8. API Specification

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/auth/login` | POST | Authenticate & retrieve JWT tokens |
| `/api/submissions` | POST | Submit snippet, archive, or repo URL |
| `/api/submissions/:id` | GET | Retrieve overall submission metadata and status |
| `/api/submissions/:id/events` | GET | **SSE endpoint**: Streams real-time progress steps (`static_complete`, `ai_complete`, `sandbox_verifying`, etc.) |
| `/api/submissions/:id/findings` | GET | List findings (filterable by `source`, `confidence`, `severity`) |
| `/api/findings/:id` | GET | Fetch single finding with full evidence chain and raw sandbox logs |
| `/api/findings/:id/remediate` | POST | Trigger Search & Replace patch generation and sandbox verification |
| `/api/findings/:id/dismiss` | POST | Mark false positive with justification note |
| `/api/submissions/:id/scorecard` | GET | Fetch 5-dimension score breakdown, radar chart coordinates, and assessment notes |

---

## 9. Frontend Experience & Role Specialization

### 9.1 Design System Tokens
- **Background & Panels:** `ink-base` (`#0B1420`), `ink-surface` (`#132233`), `ink-border` (`#24374A`)
- **Signals:** 
  - `signal-confirmed` (`#2DD4BF` - Teal): High confidence or sandbox-proven
  - `signal-pending` (`#F5A623` - Amber): AI-only finding under sandbox verification
  - `signal-critical` (`#C1443C` - Brick Red): High-severity exploit
- **Typography:** Display (`Fraunces`), Code & Diffs (`IBM Plex Mono`), Body UI (`Work Sans`)

### 9.2 Role-Based Views
* **Developer & Security Lead View (`/submissions/:id`):**
  * Focuses on actionable remediation: findings table, fuzzy-match corroboration tag (`AI + Semgrep`), interactive split diff viewer, and sandbox execution console logs.
* **Hiring Manager & Educator View (`/submissions/:id/assessment`):**
  * Hides raw syntax minutiae. Emphasizes the **Candidate Scorecard**:
  * 5-axis Radar visualization comparing candidate code against clean-code benchmarks.
  * Breakdown of edge-case handling percentage and architectural modularity.
  * Exportable PDF audit card for evaluation records.

---

## 10. Phased Build Plan

### Phase 1 — Ingestion & Deterministic Static Cross-Check
- Set up Django, DRF, Celery, and Redis with Docker Compose.
- Implement `apps/submissions`: Ingest raw code or archive; run Tree-sitter to parse syntax trees and extract symbols.
- Implement `apps/static_crosscheck`: Wrap Semgrep and Bandit CLI runners; normalize outputs using `taxonomy_map.json`.

### Phase 2 — AI Reasoning & Merge Engine (The Core IP)
- Implement `apps/ai_reasoning`: Construct system prompt with strict JSON schema enforcement; emit candidate findings.
- Implement `apps/merge_engine`: Build fuzzy matching ($\pm 5$ lines, enclosing function matching, CWE taxonomy equivalence).
- Unit test the merge engine thoroughly with synthetic inputs.

### Phase 3 — Sandbox Verification Engine
- Build base runner Docker images (`python-runner`, `node-runner`) containing test runners (`pytest`, `jest`).
- Build `apps/sandbox`: Use the Docker Python SDK to launch ephemeral, isolated containers (`--network none`, resource-constrained).
- Prompt the LLM to write targeted security test harnesses for `ai_only` findings. Verify that the harness confirms the flaw.

### Phase 4 — Remediation & 5-Dimension Scorecard
- Implement `apps/remediation`: Search & Replace patch generation; re-run sandbox harness against patched code.
- Implement `apps/scorecard`: Calculate deterministic scores for Security, Maintainability (`radon`/`lizard`), Efficiency, Architecture, and Edge-Case Handling.

### Phase 5 — React Dashboard & SSE Real-Time Streaming
- Implement the SSE endpoint `/api/submissions/:id/events` in Django to push progress state changes.
- Build React interface: Evidence trail panel, split-diff patch review, and Recharts 5-axis radar chart.
- Add role switching between Developer and Evaluator/Hiring Manager views.

---

## 11. Testing Strategy

| Target | Test Approach |
|---|---|
| **Merge Engine** | **100% unit test coverage.** Feed synthetic permutations: same line/different CWE, different line within $\pm 5$ lines/same CWE, and different functions. Assert correct `both` / `ai_only` / `static_only` tagging. |
| **Taxonomy Mapper** | Ensure all standard Bandit and Semgrep rule IDs map cleanly to valid `CWE-XXX` identifiers without throwing unmapped key errors. |
| **Sandbox Isolation** | Security integration test: Attempt outbound network call inside sandbox (must fail with network error). Attempt memory exhaustion (container must terminate safely via `OOMKilled`). |
| **Search & Replace Engine** | Test patch application when indentation differs or multiple matching lines occur; ensure AST validation fails gracefully if patch produces invalid syntax. |

---

## 12. Guardrails (What Not to Build in v1)
1. **No custom AST compiler:** Rely on Tree-sitter for symbol navigation and Semgrep for AST rule execution.
2. **No self-hosted LLMs:** Use Claude 3.5 Sonnet or GPT-4o via API. Local consumer hardware cannot reliably execute multi-step security reasoning with strict JSON validation.
3. **No full IDE extensions:** Demonstrate editor compatibility through a lightweight CLI or a single GitHub Action.
4. **No languages beyond Python, JavaScript, and Java:** Validate and polish the pipeline across these three primary ecosystems before expanding.
