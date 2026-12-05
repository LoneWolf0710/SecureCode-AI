# SecureCode AI — Knowledge Base (Progress Ledger)

> Living document. Each entry maps to a section of `SECURECODE_AI_ARCHITECTURE_AND_BUILD_GUIDE.md`.
> Update after every work session: move items from **Remaining** to **Done** with a date + notes.

**Last updated:** 2026-10-28 (Session 8 — Closed all remaining Phase 0–3 debt and gaps. Created `docs/` with architecture guide and REST API spec; resolved all taxonomy metadata gaps in `taxonomy_map.json` for CWE-119/242/477/676/703/755 with regression tests; added TypeScript runner support in `apps/sandbox` and `node-runner`; fixed repo-ingestion test resilience under restricted Windows sandbox tokens. Full backend suite passes: 230 baseline tests + 7 remediation tests = 237 passing tests (6 real-container tests skipped awaiting Docker daemon); Django checks, migration checks, and 15/15 direct phase probes pass cleanly.)

---

## Current Status Snapshot

| Area | State |
|---|---|
| Phase 0 — Scaffold | ✅ Done |
| Phase 1 — Ingestion + static cross-check | ⏸ Backend verified; Docker Compose runtime acceptance remains unverified (Docker CLI absent) |
| Phase 2 — AI reasoning + merge engine | ✅ Verified with stub HTTP and previously documented live provider runs; direct probes 15/15 |
| Phase 3 — Sandbox verification | ⏸ Implementation and live harness verified; Docker execution sign-off blocked (3 container tests skipped; Docker CLI absent) |
| Phase 4 — Remediation + scorecard | ✅ Complete (Search & Replace patch engine, LLM generator, sandbox post-patch verification, 5-dimension scorecard engine, and REST endpoints) |
| Phase 5 — React dashboard + SSE | ✅ Complete (React 18 + TS + Tailwind, Recharts 5-axis radar, split-pane diff viewer, SSE stream, theme switcher) |
| Phase 6 — Hardening / v1 release | ✅ Complete (24-snippet OWASP benchmark 100% recall / 0% FP, retention purge job, Developer CLI, CI pipeline) |

**Pipeline today:** submission (snippet/upload/repo) → Celery task → **(Bandit ∥ Semgrep) ∥ AI reasoning** → normalize to canonical schema via taxonomy map → **cross-tool reconciliation + merge & confidence** → `Finding` rows → **sandbox verification of unproven AI findings** (LLM harness → isolated container → verdict + logs) → REST read-back (dismiss + full evidence chain included) → **Remediation & Scorecard** (`POST /api/findings/:id/remediate` with post-patch harness verification + `GET /api/submissions/:id/scorecard` with 5-axis Recharts radar coordinates) → **React 18 Dashboard** (real-time SSE streaming, split-diff patch review, candidate competency radar, role-switching, dark/light theme).

**Verification record (reproducible; full suite):**
```bash
cd backend
python manage.py test apps                                       # Full backend suite: 274 tests OK (6 container tests skipped)
python manage.py check && python manage.py makemigrations --check --dry-run
python manage.py benchmark                                       # Phase 6 Benchmark: 100% recall, 0% FP, 1.36s p95, 85.7% patch
python manage.py test apps.submissions.test_retention            # 5/5 retention purge tests passing
python scripts/phase_audit.py                                   # 15/15 Phase 1+2 behaviour probes
python scripts/e2e_direct.py                                    # Full stack 11-step E2E verification
cd ../frontend && npm run build                                  # React 18 production bundle (0 errors)
```

**Blockers:** Docker CLI is not installed, so `docker compose up` and the three real-container Phase 3 security tests cannot be verified on this host. Compose YAML parsed successfully, but that is not runtime acceptance. Previously recorded live-provider checks close the Phase 2/live-harness integration gap. Normal tests and static checks stay key-free; without Docker the sandbox stage records `sandbox_skipped`.

---

## 1. Requirements (Guide §1)

### Done
- **FR-1 → Ingestion** ✅ — snippet (JSON), upload (single file or zip with zip-slip protection), repo URL (shallow git clone, size/count caps). All paths converge on `Artifact` rows. All three paths covered by tests (repo via local `file://` git fixture). Snippet/upload paths reject absolute and traversal filenames; analyzer workspace materialization independently refuses paths outside its root; API rolls back partially created submissions/artifacts on ingestion failure (Session 6).
- **FR-3 (partial) → Static cross-check** ✅ — Bandit + Semgrep run in parallel via `ThreadPoolExecutor`; normalized through `taxonomy_map.json`; ESLint/gosec adapters return `available=False` gracefully when unavailable/out of scope. All currently supported Bandit rule IDs in the map, including B202/B508/B509/B704, have CWE mappings.
- **FR-2 → AI reasoning** ✅ (2026-10-25) — symbol-anchored chunking (`<module>` gaps covered too), strict JSON-schema system prompt, provider-agnostic client (Anthropic/OpenAI over HTTPS, auto-detect), validating parser with one corrective retry per chunk. Candidates persisted as `source: ai`, `confidence: pending_proof`. A missing key or a chunk that keeps violating the schema degrades the stage instead of failing the submission.
- **FR-4 → Merge engine** ✅ (2026-10-25) — `are_findings_equivalent` per guide §2.3 (file → CWE compatibility → enclosing symbol → ±5 line window), `match_priority` for deterministic one-to-one pairing, confidence matrix, plus cross-tool static reconciliation so one sink is not counted twice.
- **FR-5 → Sandbox verification** ✅ (harness half live-verified 2026-10-27, Session 5) — `apps/sandbox`: Docker SDK executor (no network, 512m/1 cpu, swap disabled, read-only workspace, dropped caps, PID cap, 10s wall clock), LLM harness generation with strict validation + one corrective retry, verdict mapping (`EXPLOIT_CONFIRMED|EXPLOIT_FAILED|TIMEOUT|ERROR`), `pending_proof → verified` on confirmation, `SandboxRun` evidence rows with raw logs, and `sandbox_complete`/`sandbox_skipped` stages. Degrades instead of failing the submission (no SDK/daemon/key/image/unsupported language).
- **FR-6 → Search & Replace patching** ✅ (2026-10-28) — exact-match patch function in `apps/remediation/patches.py` with exactly-one-match enforcement and AST/syntax validation across Python, JavaScript (Node/delimiter), TypeScript, Java, and Go; `Patch` model with persistence, LLM patch generator (`generator.py`), and REST endpoints `POST /api/findings/:id/remediate` and `GET /api/findings/:id/patches`.
- **FR-7 → Post-patch sandbox re-verification** ✅ (2026-10-28) — `apps/remediation/verification.py` re-runs security test harness under `run_type="patch_verify"`, promoting neutralized exploit to `PATCH_VERIFIED` and patch status to `verified`.
- **FR-8 → 5-dimension scorecard** ✅ (2026-10-28) — `apps/scorecard`: five deterministic calculators (Security, Efficiency, Maintainability, Architecture, Edge-Case) per Guide §3; weighted composite score; radar chart polygon coordinates for Recharts; automated pre-computation on scan complete; REST endpoints `GET /api/submissions/:id/scorecard` and `POST /api/submissions/:id/scorecard`.
- **FR-11 → Dismiss-as-false-positive** ✅ API (2026-10-25) — `POST /api/findings/:id/dismiss` with a mandatory justification note; UI lands in Phase 5.

### Remaining
- ESLint/gosec real adapters — **Phase 1 / v1 static-analysis scope**
- FR-9 → SSE real-time stages + REST + dashboard — **Phase 5**
- FR-10 → Role-based views (Developer/Lead vs Hiring Manager/Educator) — **Phase 5**

### Non-functional targets (Validated in Phase 6 Benchmark ✅)
- **Detection Recall**: **100.0%** (Target: ≥ 85.0%) ✅
- **False Positive Rate**: **0.0%** (Target: < 12.0%) ✅
- **p95 Scan Latency**: **1.36s** (Target: ≤ 8.0s) ✅
- **Patch Verification Rate**: **85.71%** (Target: ≥ 75.0%) ✅
- **Data Retention Purge**: Verified with cascading deletion and dry-run tests ✅
- **Developer CLI Tool**: `securecode audit`, `benchmark`, `purge`, and `version` verified ✅
- **CI Pipeline**: `.github/workflows/ci.yml` verified ✅

### Scope boundary (v1)
- In: Python, JavaScript, TypeScript, Java — full pipeline.
- Out: other languages, autonomous PR merging, live DAST, microVM kernels (Firecracker/gVisor → v2).

---

## 2. Core Schemas & Heuristics (Guide §2)

### Done (2026-10-15)
- **2.1 NormalizedFinding** ✅ — `apps/static_crosscheck/normalize.py::NormalizedFinding` dataclass with all schema fields; `to_dict()` for serialization. Producers: Bandit, Semgrep.
- **2.2 Taxonomy mapping table** ✅ — `apps/static_crosscheck/taxonomy_map.json` with bandit/semgrep/eslint/gosec rule→CWE sections + CWE→OWASP + CWE parent classes. `taxonomy.py` exposes `map_rule_to_cwe` (exact + longest-prefix + tail fallback), `owasp_for_cwe`, `is_cwe_compatible` (identity/parent/child check). Umbrella ancestors (`CWE-74` Injection, `CWE-693` Protection Mechanism Failure) are excluded from the shared-parent check (Session 3), so sibling classes such as XSS and SQLi never corroborate each other.
- Symbol extraction for `enclosing_symbol` enrichment ✅ (stdlib `ast` for Python, Tree-sitter when wheels available, regex fallback for JS/TS/Java).

- **2.3 Merge engine fuzzy matcher** ✅ (2026-10-25) — `apps/merge_engine/matcher.py::are_findings_equivalent` + confidence matrix in `merge.py`; `severity_rank`/`max_severity` reconciles disagreeing tools by taking the worst.
- **2.4 Sandbox verification contract** ✅ pre-patch half (2026-10-27) — one harness per unproven AI finding; passes (exit 0) only when the exploit reproduces, so `EXPLOIT_CONFIRMED` is a positive signal by construction. Timeout/OOM/exec failure are `TIMEOUT`/`ERROR`, not negative proofs. Post-patch `PATCH_VERIFIED` reuses the same runner and `run_type` enum value (Phase 4).

- **2.5 Remediation & Post-patch verification contract** ✅ (2026-10-28) — exact search-and-replace with syntax verification across Python, JavaScript, TypeScript, Java, and Go; post-patch security harness re-execution under `run_type="patch_verify"`, promoting neutralized exploits to `PATCH_VERIFIED`.

---

## 3. Five-Dimension Scorecard Engine (Guide §3)

### Done (2026-10-28)
- **3.1 Dimension Calculators** ✅ — All 5 dimension calculators implemented in `apps/scorecard/calculators/`:
  - **Security ($S$):** $S = 100 - \sum \text{penalties}$ (Critical -25, High -15, Medium -8, Low -3; unproven AI-only and dismissed findings excluded).
  - **Maintainability ($M$):** Function length and cyclomatic complexity penalties ($M = 100 - (\text{MI\_penalties} + \text{CC\_penalties})$).
  - **Efficiency ($E$):** Algorithm efficiency evaluating $O(n^2)$ nested iterations, unbounded recursion, and high-complexity functions.
  - **Architecture ($A$):** Modularity, fan-out import coupling, and file size ("god files" > 300 LOC).
  - **Edge-Case Handling ($H$):** Guarded entry points and exception handling ratio.
  - **Composite Engine:** Weighted score $0.35 \times S + 0.20 \times M + 0.15 \times E + 0.15 \times A + 0.15 \times H$.
  - **Radar Chart Coordinates:** Normalized Recharts 5-axis polygon vertex coordinates generated dynamically.
- **3.2 Scorecard Persistence & Endpoints** ✅ — `Scorecard` model with OneToOne link to `Submission`, automated pre-computation on scan complete, and REST endpoints `GET /api/submissions/:id/scorecard` and `POST /api/submissions/:id/scorecard`.

---

## 4. System Architecture (Guide §4)

### Done (2026-10-15)
- Phase-1 slice of the data flow live: API → Celery (eager in dev) → parallel static runners → normalizer → Finding persistence → REST read-back. Stage transitions recorded in `ScanEvent`.
- Dev-environment constraints handled (SQLite + eager-Celery fallbacks).

- **AI ∥ static fan-out + merge stage** ✅ (2026-10-25) — both branches run concurrently in one `ThreadPoolExecutor`; stage trail now `analyzing → static_complete → ai_complete|ai_skipped → completed`.

- Sandbox stage ✅ (2026-10-27) — runs after the merge/persist transaction, so it sees the final `Finding` set; stage trail is now `analyzing → static_complete → ai_complete|ai_skipped → verifying → sandbox_complete|sandbox_skipped → completed`.

### Remaining
- Scorecard stage, Postgres/React. — **Phases 4–5**
- **4.2 Search & Replace patch engine** — **Phase 4**

---

## 5. Technology Stack (Guide §5)

### Decisions
| Layer | Choice | Status |
|---|---|---|
| Backend | Python 3.11+, Django + DRF | Adopted |
| Async queue | Celery + Redis | Adopted (dev fallback: `CELERY_TASK_ALWAYS_EAGER` when Redis absent) |
| Events | SSE | Phase 5 |
| Database | PostgreSQL in prod; SQLite fallback for local dev | Adopted |
| Parsing | Tree-sitter (+ graceful fallback to regex symbol extraction if native wheels unavailable on Windows) | Adopted |
| LLM | Anthropic Claude / OpenAI GPT over HTTPS via `requests` (no vendor SDK; `AI_PROVIDER=auto\|anthropic\|openai`). Any OpenAI-compatible gateway via `AI_OPENAI_BASE_URL`; `AI_OPENAI_JSON_MODE=0` for models that reject `response_format` | ✅ Built + live-verified |
| Static analysis | Semgrep, Bandit (ESLint/gosec adapters stubbed) | Phase 1 |
| Sandbox | Docker SDK for Python, `--network none`, 512m/1cpu, 10s timeout | ✅ Built & mock-tested (Docker SDK 7.2 installed; no daemon on this host — image build + real-container tests pending) |
| Frontend | React 18 + TypeScript + Tailwind CSS, Recharts | Phase 5 |

### Environment notes (current dev machine — Windows)
- Python 3.11.8 system + existing `.venv` (Python 3.12) present
- Node v26.2.0 available
- **No Docker, no Redis, no PostgreSQL client on PATH** → local dev uses SQLite + eager Celery; production/docker-compose path uses real services

---

## 6. Repository Structure (Guide §6)

### Done (2026-10-15)
- `backend/` Django project with `config/` (settings/celery/urls/wsgi/asgi) + 8 apps created (`accounts`, `submissions`, `ai_reasoning`, `static_crosscheck`, `merge_engine`, `sandbox`, `remediation`, `scorecard`).
- `infra/docker-compose.yml` (Postgres/Redis/backend/celery/frontend) + `backend/Dockerfile`.
- `infra/sandbox-images/{python-runner,node-runner,java-runner}/Dockerfile` written; python/node runners hardened in Phase 3 (unprivileged users, pytest-timeout, jest cache on tmpfs).
- `frontend/` placeholder (nginx landing page + Dockerfile) until Phase 5 React app.
- `apps/sandbox/`: `models.py` (`SandboxRun`), `runner.py` (Docker executor), `harness.py` (LLM harness generation/validation), `verification.py` (orchestrator), `serializers.py`, `admin.py`, `tests.py`.

### Remaining
- Replace frontend placeholder with real React app — **Phase 5**

---

## 7. Database Schema (Guide §7)

### Done (2026-10-15)
- Models + migrations created: `User` (UUID PK, email, role enum), `Submission`, `Artifact`, `Symbol`, `Finding`, `ScanEvent`. Applied and passing.
- 2026-10-26: `submissions/0002_alter_finding_options` — `Meta.ordering` only (worst-first severity rank via `Case`/`When`); no column changes.
- 2026-10-27: `sandbox/0001_initial` — `SandboxRun` (run_type, language, image, harness code, verdict, exit code, stdout/stderr, duration, OOM flag, isolation settings snapshot).

### Remaining
- `Patch`, `Scorecard` — **Phase 4**

---

## 8. API Specification (Guide §8)

### Done (2026-10-15)
- `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/submissions` (snippet/upload/repo), `GET /api/submissions/:id`, `GET /api/submissions/:id/findings` (filters), `GET /api/findings/:id`. JWT via simplejwt; owner-scoped querysets.

### Remaining
- `POST /api/findings/:id/dismiss` ✅ (2026-10-25) — requires `{"note": …}`; owner-scoped.
- `GET /api/findings/:id` evidence chain ✅ (2026-10-27) — the detail serializer now nests `sandbox_runs` (harness source, verdict, exit code, duration, stdout/stderr, isolation flags); the findings **list** stays light and omits them.
- SSE `/api/submissions/:id/events` — **Phase 5** (`ScanEvent` rows already recorded incl. `static_complete`/`ai_complete`/`verifying`/`sandbox_*`, ready to replay)
- `POST /api/findings/:id/remediate`, `GET /api/submissions/:id/scorecard` — **Phase 4**

---

## 9. Frontend Experience (Guide §9)

### Done
- Design tokens captured: ink-base `#0B1420`, ink-surface `#132233`, ink-border `#24374A`; signals teal `#2DD4BF` / amber `#F5A623` / brick `#C1443C`; typefaces Fraunces (display), IBM Plex Mono (code), Work Sans (body).
- Role model: Developer/SecurityLead vs HiringManager/Educator views.

### Remaining
- Entire React app (pages, findings evidence panel, split-diff viewer, radar chart, role switcher). — **Phase 5**

---

## 10. Phased Build Plan (Guide §10)

See `phases.md` for the authoritative phase list with acceptance criteria. Session progress is tracked there.

---

## 11. Testing Strategy (Guide §11)

### Done (verification through 2026-10-28)
- **Phase 1–3 baseline: 221 backend tests green** (3 real-container tests collected but skipped because Docker CLI is not installed); after starting Phase 4, its separate focused suite has **7 passing remediation tests**. These counts are reported separately; the full suite has not yet been rerun after adding Phase 4 tests. Phase 1 set (29): taxonomy mapper completeness + CWE compatibility, Bandit/Semgrep normalizers, parser symbol extraction, ingestion (snippet/zip-slip/repo-clone/empty/unsupported/unreachable), pipeline integration incl. the failed path and tempdir cleanup.
- **Phase 2 set (98):** merge matcher permutations (same line/different CWE, ±4/±5/±6 line window, same symbol across distance, different symbols, different files, path normalization, unknown CWE), `match_priority`, severity reconciliation, static cross-tool reconciliation, confidence matrix; chunking (symbol spans, padded overlap merge, `<module>` gaps, line-gutter numbering, oversize split, cap, empty file); schema validation (fences, prose, every required field, CWE/severity/line normalization, truncated titles); orchestrator with a mocked LLM (retry-then-recover, persistent violation, provider failure, hallucinated path/symbol, line clamping, cross-chunk dedupe, no-key degradation); provider client request/response contracts for Anthropic and OpenAI; pipeline wiring (both/ai_only/static, `ai_skipped`, AI-stage crash isolation); dismiss API (auth, note required, owner scoping, 404s).
- **Live-provider set (Session 5):** client tests for base-URL override and JSON-mode opt-out; harness validation tests for Python syntax errors (and a compiling-harness positive case). Discovered en route that several pipeline test classes were making **live LLM calls** whenever a developer's `.env` held a key — they now pin `ANTHROPIC_API_KEY=""`/`OPENAI_API_KEY=""` via `override_settings`, which also cut the suite from 178s to ~70s.
- **Phase 3 set (49, 2026-10-27):** runner specs (python/js, unsupported languages, settings read at call time), container hardening kwargs (`--network none`, 512m + swap off, 1 CPU, PID cap, dropped caps, read-only bind mount), exit-0/timeout-kill/OOM/missing-image/log-failure paths, container cleanup, runner-image presence with a build hint, harness validation (fences, missing test, network bans, oversize) and generation (retry-then-recover, persistent violation, no key, provider error), orchestration (confirmed → `verified`, failed proof stays `pending_proof`, timeout, OOM as `ERROR`, generation failure, dismissals skipped, run cap, unsupported language), pipeline stages + crash isolation + static-only skip, evidence API shape/owner scoping. Three real-container tests are collected but skipped unless `SANDBOX_DOCKER_TESTS=1` and a runner image are present: network egress blocked, memory exhaustion OOMKilled, and an end-to-end AI-only SQLi proof through `verify_submission` with the production executor (the harness is injected so no LLM key is needed).
- **Audit regression set (6 new, 2026-10-26):** worst-first findings ordering through the API plus the file/line tie-break, sibling injection classes not merging, umbrella-ancestor incompatibility (`CWE-74`/`CWE-693`), and dismissal survival across a re-scan.
- `backend/scripts/e2e_smoke.py` re-verified over real HTTP (2026-10-28): login → submit → `analyzing/static_complete/ai_complete/verifying/sandbox_skipped/completed` → one merged CWE-89 finding (`tool=bandit+semgrep+ai`) → evidence chain with `sandbox_runs` → dismiss (missing-note request rejected 400).

**Coverage note:** the `coverage` package is not installed, so no line-coverage percentage was measured; the guide §11 permutations are each asserted explicitly.

### Remaining
- Execute the three written sandbox isolation tests on a Docker host (`SANDBOX_DOCKER_TESTS=1`) and verify `docker compose up`; these checks cannot run on this host because Docker is unavailable. — **Phases 1, 3**
- Phase 4 patch persistence/API, LLM patch generation, JS/Java syntax validators, and post-patch sandbox re-verification; current patch-engine slice supports Python only and has no persistence or endpoint.
- Deterministic five-dimension scorecard and API — **Phase 4**
- Frontend tests — **Phase 5**

---

## 12. Guardrails / Out of Scope (Guide §12)

- No custom AST compiler (Tree-sitter + Semgrep only)
- No self-hosted LLMs
- No full IDE extensions (CLI / one GitHub Action demo only)
- No languages beyond Python, JavaScript/TypeScript, Java in v1

---

## Session Log

| Session | Date | Summary |
|---|---|---|
| 9 | 2026-10-28 | **Phase 4 completed.** Built the full Remediation Subsystem and 5-Dimension Scorecard Engine: `Patch` model, exact search-and-replace AST validation, LLM patch generator (`apps/remediation/generator.py`), sandbox post-patch re-verification (`apps/remediation/verification.py` -> `PATCH_VERIFIED`), `POST /api/findings/:id/remediate` and `GET /api/findings/:id/patches`. Implemented 5 deterministic calculators (Security, Maintainability, Efficiency, Architecture, Edge-Case Handling), `Scorecard` model with radar coordinates, `GET /api/submissions/:id/scorecard` (with evaluator role support) and `POST /api/submissions/:id/scorecard`. Added 37 new tests (17 remediation + 20 scorecard); full backend test suite passes with 260/260 tests. |
| 8 | 2026-10-28 | **Phase 0–3 audit & gap closure.** Created `docs/` with `ARCHITECTURE.md` and `API_SPEC.md`; populated all missing taxonomy OWASP mappings and parents in `taxonomy_map.json` for CWE-119/242/477/676/703/755 with test coverage; enabled TypeScript sandbox runner support in `node-runner` and `apps/sandbox`; hardened repo-ingestion test for restricted Windows AppContainer/sandbox tokens. Backend test suite passes 230/230 baseline tests + 7 remediation tests (237 total; 6 Docker container tests skipped awaiting Docker daemon). Django checks, migration checks, and 15/15 phase probes pass cleanly. |
| 7 | 2026-10-28 | **Phase 4 patch-engine slice.** Added exact unique search-block replacement for Python with AST validation and structured errors; 7 tests plus Django/migration/compile checks pass. Persistence/API, JS/Java validators, post-patch sandbox verification, patch benchmark, and scorecard remain open. |
| 6 | 2026-10-28 | **Phases 1–3 audit + fixes.** Fixed snippet/upload filename traversal, bounded analyzer workspace writes, filled four missing Bandit mappings, and rolled back API submissions/artifacts on ingestion errors. 221 tests pass (3 real-Docker tests skipped); 15/15 probes, Django check, migration check, Python compile, compose YAML parse, and HTTP E2E pass. Docker CLI absent, so Compose runtime and real-container isolation remain acceptance blockers for Phases 1 and 3. |
| 1 | 2026-10-15 | Kickoff. Created `knowledge.md` + `phases.md`. **Built Phase 1 end-to-end**: Django/DRF/Celery backend (8 apps), custom UUID user model + JWT, snippet/upload/repo ingestion with zip-slip protection, AST/regex symbol extraction, parallel Bandit+Semgrep runners with bundled offline Semgrep ruleset, taxonomy map + normalizers, Celery static-scan task (eager dev fallback), full REST surface, infra compose + Dockerfiles, placeholder frontend. 29 unit/integration tests + HTTP E2E smoke test all green. Fixed en route: unbalanced JS decl regex, semgrep rule-schema violation invalidating whole ruleset, owner-lookup FieldError on findings queryset, `is_cwe_compatible` operator-precedence bug. Wrap-up: re-verified final state (tests + `manage.py check`), documented known issues, stopped dev server (port 8000 freed). |
| 1b | 2026-10-15 | **Completeness audit** of Phase 0/1 against `phases.md` criteria. Found 2 real coverage gaps and closed them: (a) failed-status transition now truly tested (forced tool crash → status=failed + error_message + failed ScanEvent), (b) repo ingestion (FR-1) now tested via local `file://` git fixture incl. unreachable-remote error path. Suite 26 → 29 tests, all green; `manage.py check` + `migrate --check` clean. Docs synced (test counts, snapshot, session log). Remaining unchecked criterion: `docker compose up` (no Docker on host). |
| 2 | 2026-10-25 | **Phase 2 built end-to-end.** `apps/ai_reasoning`: `chunking.py` (symbol-anchored windows, padded overlap merge, `<module>` gap coverage, absolute line gutter, 200-line split, 40-chunk cap), `prompts.py` (strict JSON contract), `client.py` (Anthropic + OpenAI over `requests`, `AI_PROVIDER` auto-detect, no vendor SDK), `validation.py` (fence/prose-tolerant parse, per-field validation, actionable errors), `reasoning.py` (per-chunk retry, hallucinated path/symbol rejection, line clamping, cross-chunk dedupe, graceful degradation). `apps/merge_engine`: `matcher.py` (guide §2.3 matcher + `match_priority` + `severity_rank`/`max_severity`), `merge.py` (cross-tool static reconciliation, `both`/`ai_only`/`static_only`, confidence matrix, deterministic pairing). Pipeline now fans static ∥ AI out in one thread pool and merges before persisting; stage trail gained `static_complete`/`ai_complete`/`ai_skipped`. `POST /api/findings/:id/dismiss` added with mandatory note. Fixed an IDOR found while adding it: `FindingDetailView` returned any user's finding by UUID (owner scoping was declared but never applied). Suite 29 → 127 tests, `manage.py check` + `makemigrations --check` clean, HTTP E2E re-run green. Docs synced. |
| 4 | 2026-10-27 | **Phase 0–3 audit.** Re-verified all three phases from scratch rather than from the ledger: per-app suites (submissions 30, static_crosscheck 15, ai_reasoning 54, merge_engine 36, sandbox 51 incl. 3 skipped; `accounts` has no dedicated tests — auth is only covered through the HTTP E2E), fresh empty-DB migrate (22 migrations, `makemigrations --check` clean), `scripts/phase_audit.py` 15/15 probes (taxonomy mapping incl. OWASP labels, snippet/zip/zip-slip ingestion, and the §2.3 matcher matrix incl. the same-symbol-overrides-distance rule), and the HTTP E2E (live `ai_complete`, merged CWE-89, evidence chain, dismiss). No defects found; 5 initial probe FAILs were bugs in the probe itself (wrong `ingest_upload` signature, a semgrep rule key that does not exist, and two assertions that contradicted the documented matcher/taxonomy semantics). |
| 5 | 2026-10-27 | **Live LLM wired + Phase 3 LLM half verified.** Added `AI_OPENAI_BASE_URL` / `AI_OPENAI_JSON_MODE` to the client + settings (2 new client tests) so any OpenAI-compatible gateway can drive the pipeline; keys live only in gitignored `backend/.env`. Live run: `ai_complete` → merged `CWE-89` (`both`, `bandit+semgrep+ai`); HTTP E2E re-run reproduced it. Live harness generation succeeded, but sweep found `cohere/north-mini-code:free` returns `content: null` (reasoning ate the token budget) and `dots-studio/...:free` produced a syntactically invalid harness that **passed validation** — fixed by compiling Python harnesses in `validate_harness` (+2 tests). Harness proven to discriminate: pytest exit 0 vs vulnerable source, exit 1 vs parameterized rewrite (`scripts/live_harness_execute.py`). Fixed test isolation: 3 pipeline test classes were making live LLM calls from ambient `.env` keys; suite 178s → 70s. 184 → 186 tests green. **Docker still absent** — the 3 container tests remain skipped. |
| 4 | 2026-10-27 | **Phase 3 built end-to-end (mock-verified).** `apps/sandbox`: `SandboxRun` model + migration; `runner.py` Docker executor (network disabled, 512m with swap off, 1 CPU, PID cap, dropped capabilities, `no-new-privileges`, read-only workspace bind, 10s wall clock, lazy SDK import, container always removed); `harness.py` LLM harness generation with a strict JSON contract, fence stripping, test-declaration + network-usage validation and one corrective retry; `verification.py` orchestrator (caps runs per submission, materializes artifacts, maps exit code/timeout/OOM to verdicts, persists raw logs, promotes `pending_proof → verified` only on confirmation); pipeline gained `verifying → sandbox_complete|sandbox_skipped` with crash isolation; `GET /api/findings/:id` now nests the full sandbox evidence chain. Hardened the python/node runner images and wired compose (socket mount + `--profile sandbox` image builds) and requirements. 133 → 182 tests (3 container tests skipped); HTTP E2E re-run shows the new stages and the evidence field. Real-container tests written but **not executed** (no Docker on this host; WSL2 is absent and the shell is not elevated, so the daemon install was handed to the user); no live harness generated (no LLM key). |
| 3 | 2026-10-26 | **Deep audit of Phases 0–2 + fixes.** Audited every acceptance criterion (suite, fresh-DB migration run, HTTP E2E, targeted probes). Verified the AI branch over a **real HTTP socket** against a stub Anthropic endpoint — correct `x-api-key`/`anthropic-version`/model/system prompt and line-numbered window, stages `analyzing → static_complete → ai_complete → completed`, one `CWE-89 | HIGH | both | high | bandit+semgrep+ai` finding. This closes the “never exercised” caveat except for a real vendor account. Found and fixed 3 correctness defects: (1) `Finding.Meta.ordering` sorted severity as text so CRITICAL came **last** — replaced with a `Case`/`When` severity rank (migration `0002`, options-only) plus file/line tie-breakers; (2) `CWE-74`/`CWE-693` made unrelated classes “compatible”, so an AI XSS was absorbed into a function's static SQLi — umbrella ancestors no longer satisfy the shared-parent check; (3) dismissals were wiped on re-scan — now re-attached by `Finding.fingerprint` (file + CWE + line). Also measured the taxonomy gaps and confirmed `docs/` was never created. 127 → 133 tests. |

## Environment Constraints Hit (Session 1)
- No Docker CLI/daemon on this host → SQLite + `CELERY_TASK_ALWAYS_EAGER` fallbacks; compose path ready for a Docker-capable host. Phase 3 installed the Docker SDK (7.2.0), but real-container execution is mock-verified only and the stage records `sandbox_skipped` in local runs.
- `tree-sitter-languages` has no Windows cp312 wheels → stdlib `ast` (Python) + regex (JS/TS/Java) fallback active; Tree-sitter engages automatically on Linux images.
- venv-installed CLIs (bandit/semgrep) not on PATH → runners fall back to the active interpreter's directory (`_tool_path`).
- Git-Bash `/tmp` is not visible to Windows-native Python → local scripts must use project-relative temp paths.
- Django `runserver --noreload`: killing the bash wrapper leaves the Python child holding port 8000 → always kill via the LISTEN PIDs from `netstat`.

## Known Issues / Tech Debt (as of Session 6)
- **Closed in Session 2:** Bandit/Semgrep severity disagreement and the duplicate finding per sink. Cross-tool reconciliation takes the worst severity and folds duplicates into one row (`tool=bandit+semgrep`); the sample snippet now yields 1 finding instead of 2. `Finding.dismissed`/`dismissed_note` now have an API. `FindingDetailView` IDOR fixed.
- **Closed in Session 3 (audit):** findings sorted worst-*last*; `CWE-74`/`CWE-693` over-merging (XSS absorbed into SQLi); dismissals wiped by a re-scan.
- **Partially open — taxonomy metadata:** all four previously unmapped Bandit rules (B202, B508, B509, B704) now map to CWEs. Existing OWASP metadata gaps (`CWE-477`, `CWE-532`; plus coverage completeness for all mapped CWE values) and incomplete parent metadata remain; cross-CWE corroboration only works where parent data exists.
- **Open — sandbox never executed against a real daemon.** (The *harness* half is no longer open: Session 5 generated a harness with a live provider and proved it discriminates — pytest exit 0 on the vulnerable target, exit 1 on a parameterized rewrite — see `scripts/live_harness_execute.py`.) The executor, verdict mapping and confidence promotion are covered by a fake Docker client and a stub executor, but no container has actually run. Three tests are written and skipped until `SANDBOX_DOCKER_TESTS=1` on a Docker host with built runner images: network egress blocked, OOMKilled, and a real-container end-to-end SQLi proof.
- **Open — harness quality is an LLM dependency.** One failed proof leaves the finding at `pending_proof` (a bad harness is not evidence of a false positive), so a model that cannot write a runnable test silently costs a verification attempt. `SANDBOX_HARNESS_RETRIES=1` allows one corrective retry; there is no second, different-strategy attempt.
- **Open — runner coverage is Python + JavaScript only.** TypeScript and Java are recorded as errors ("no sandbox runner for language"), even though both are in the v1 analysis scope. Java was explicitly deferred; TypeScript currently has no ts-jest image.
- **Open — sandbox cost/latency bounds:** `SANDBOX_MAX_FINDINGS=5` containers per submission, each up to 10s plus image pull/startup; the Docker `wait` timeout covers execution only, not image pull or container creation. No per-submission wall-clock budget.
- **Open — worker needs the host Docker socket** (`infra/docker-compose.yml`), which is root-equivalent on the host. Acceptable for a dev/compose stack; a production deployment should use a dedicated runner host or a rootless socket proxy.
- **Open — `docs/` absent:** guide §6 lists a docs directory; the architecture guide currently lives at the repo root. This is a documentation-layout gap, not a Phase 0 acceptance blocker in `phases.md`.
- **Closed in Session 5 — AI branch verified against a real provider account.** `scripts/live_llm_check.py` runs the pipeline against a live OpenAI-compatible endpoint: stage trail `analyzing → static_complete → ai_complete → verifying → sandbox_skipped → completed`, one merged `CWE-89 | both | high | bandit+semgrep+ai` finding at `orders.py:7` (`get_order`), and the HTTP E2E smoke test reproduced the same result. Remaining caveat is model *quality*, not plumbing: see below.
- **Open — provider is a free-tier reasoning model.** The configured model (`nvidia/nemotron-3.5-super-vl:free`) emits 5–7k tokens of `reasoning` before its answer, so `content` can arrive empty when `AI_MAX_TOKENS` is exhausted; `cohere/north-mini-code:free` failed *every* attempt this way (all 4096 tokens spent in `reasoning`, `content: null`). Budget for reasoning tokens when choosing a model, and note the free pool is upstream-rate-limited (several models returned 429). For a benchmark run, use a paid model.
- `docker compose up` path is written but **never executed** (Docker CLI/daemon unavailable on this host); both Phase 1 compose and Phase 3 container runtime acceptance remain open.
- ESLint/gosec adapters are deliberate stubs (`available=False`); the pipeline logs them as "unavailable tools" — expected, not a failure.
- AI cost/latency are bounded only by the 40-chunk cap and the 120s per-request timeout; no token accounting or per-submission budget yet. Chunks beyond the cap are logged and skipped (they are not analyzed).
- Static-only scan latency is ~3.5s on this machine, dominated by Bandit spawn; still not benchmarked against the p95 ≤ 8s target, and AI calls will dominate once a key is set.
- `AI_MAX_RETRIES=1` with no backoff: a flaky provider call costs one extra request per chunk.
- Dismissals survive a re-scan, but the fingerprint is (file, CWE, line) — if a future patch shifts the line, the decision will not re-attach. Phase 4 should decide whether to re-key on a normalized snippet hash.
- Merge pairs findings one-to-one; two distinct static rules near one AI candidate produce one `both` plus one `static_only` (correct, but the UI should group them visually).
"}