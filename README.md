# SecureCode AI

**Offline-first Security Auditing, Hybrid AI Reasoning, Isolated Sandbox Verification & Autonomous AST Remediation** — delivered as a standalone **Windows Desktop Application** (Tauri v2 + WebView2 + bundled Waitress/WhiteNoise) and a full **Django + React** web stack.

---

## Table of Contents

- [Overview](#overview)
- [Key Capabilities](#key-capabilities)
- [System Architecture & Pipeline](#system-architecture--pipeline)
- [Hybrid AI Engine (Offline & Online)](#hybrid-ai-engine-offline--online)
- [Deterministic Layer & Docker Micro-Sandbox](#deterministic-layer--docker-micro-sandbox)
- [Repository Layout](#repository-layout)
- [Quick Start (Windows Desktop App)](#quick-start-windows-desktop-app)
- [Development Mode](#development-mode)
- [Core API Endpoints](#core-api-endpoints)
- [Running Tests](#running-tests)

---

## Overview

Traditional static analyzers catch known syntactic patterns quickly but miss semantic business-logic flaws and produce noisy duplicates. Meanwhile, pasting proprietary repositories into cloud chat interfaces risks leaking secrets and receiving unverified line numbers or hallucinated findings.

**SecureCode AI** combines both approaches in a unified local-first workspace:
1. **Deterministic static analyzers** run offline alongside **hybrid AI chunk reasoning** (local Ollama/LM Studio or cloud providers).
2. A **CWE/OWASP Merge Engine** deduplicates findings and separates corroborated/deterministic hits (`high` confidence) from unverified AI proposals (`pending_proof`).
3. An optional **network-isolated Docker Micro-Sandbox** executes AI-generated proof-of-concept harnesses to prove exploitability before upgrading confidence to `verified`.
4. **AST-validated search-and-replace remediation** fixes defects without corrupting syntax, re-scans automatically, and updates a deterministic **5D Quality Scorecard**.

---

## Key Capabilities

- **Unified Desktop Experience:** Tauri v2 desktop wrapper + local Waitress server (`127.0.0.1:18420`) with WhiteNoise SPA serving, Framer Motion welcome intro, neutral dark-grey theme, and locally bundled `@fontsource` fonts (zero external CDN requests).
- **Server-Enforced App Lock:** Optional master passphrase stored locally in `%LOCALAPPDATA%\SecureCodeAI\app_lock.json` (PBKDF2 hashed) and enforced at the Django middleware layer (`AppLockMiddleware`, HTTP `423 Locked`).
- **4 Code Ingestion Channels:** Paste a code snippet, upload a ZIP archive (with zip-slip path traversal protection), pick a local Windows folder via native OS dialog (`@tauri-apps/plugin-dialog`), or shallow-clone a Git repository (`git clone --depth 1`) — capped at `200` files / `512 KB` per file while automatically skipping `node_modules`, `.git`, `.venv`, `dist`, `build`, and `__pycache__`.
- **AST Symbol Mapping & Code Explorer:** Extracts functions, classes, and methods across Python, JavaScript, TypeScript, and Java using Tree-sitter / stdlib `ast` / regex fallback.
- **100% Offline Static Cross-Check:** Runs **Bandit** (Python), **Semgrep** (bundled offline YAML rules, `SEMGREP_SEND_METRICS=off`), and **ESLint** (JS/TS) in isolated temp workspaces.
- **Autonomous AST & Batch Remediation:** Generates verbatim `search_block` / `replace_block` patches verified by Python AST and polyglot delimiter balancing (`RemediateFindingView` and `RemediateAllView`), re-runs scans, and exports healed projects as ZIP archives.

---

## System Architecture & Pipeline

```text
+-------------------------------------------------------------------------+
| Layer 1: Desktop UI (Tauri v2 + React/TS + Tailwind + Framer Motion)    |
+------------------------------------+------------------------------------+
                                     | REST + SSE (/api/submissions/:id/events)
+------------------------------------v------------------------------------+
| Layer 2: API & Security Gate (Django DRF + Waitress + AppLockMiddleware)|
+------------------------------------+------------------------------------+
                                     |
        +----------------------------+----------------------------+
        |                                                         |
+-------v-------------------------+     +-------------------------v-------+
| Layer 3A: Static Cross-Check    |     | Layer 3B: Hybrid AI Reasoning   |
| Bandit • Semgrep • ESLint       |     | Symbol Chunks • Secret Redact   |
+-------+-------------------------+     +-------------------------+-------+
        |                                                         |
        +----------------------------+----------------------------+
                                     |
+------------------------------------v------------------------------------+
| Layer 4: Merge Engine -> Docker Micro-Sandbox -> AST Patch & 5D Score   |
+-------------------------------------------------------------------------+
| Layer 5: Local Persistence (%LOCALAPPDATA%\SecureCodeAI • SQLite/PG)    |
+-------------------------------------------------------------------------+
```

**End-to-End Scan Stages (`backend/apps/submissions/tasks.py`):**
`queued` → `analyzing` → (`static_complete` ∥ `ai_complete`) → `merge_findings` → `verifying` (`sandbox_complete` or `sandbox_skipped`) → `Scorecard` pre-computation → `completed` / `failed`, streamed live to the UI via Server-Sent Events (`GET /api/submissions/:id/events`).

---

## Hybrid AI Engine (Offline & Online)

Configure or switch AI providers anytime from the **AI Settings** modal (persisted in `ai_settings.json` with no server restart):

| Mode | Supported Backends | Key Features |
| :--- | :--- | :--- |
| **Offline / Local** | **Ollama** (`127.0.0.1:11434/api/tags`), **LM Studio** (`127.0.0.1:1234/v1/models`), Custom Local URLs | Auto-discovers installed local models (`POST /api/ai/local-models`), zero outbound code transfer |
| **Online / Cloud** | **OpenRouter**, **OpenAI**, **NVIDIA NIM**, **Groq**, **Anthropic Claude** | 1-click presets, live remote model discovery (`POST /api/ai/models`), connection diagnostics (`POST /api/ai/test`) |
| **Static-Only** | None (`mode="none"`) | Zero-AI deterministic scans using Bandit, Semgrep, and ESLint |

**Prompt & Code Safety Controls:**
- **Symbol-Anchored Chunking (`chunking.py`):** Splits files around parsed functions/classes (`MAX_CHUNK_LINES=200`, `MAX_CHUNKS=40`, `CHUNK_PADDING_LINES=2`) with exact file line gutters.
- **Line-Preserving Secret Redaction (`redaction.py`):** Masks PEM private keys, JWTs, AWS/GitHub/AI API tokens, and hardcoded password literals with `<REDACTED_SECRET>` while preserving exact line counts.
- **Prompt Injection Defense (`prompts.py` & `validation.py`):** Wraps code inside `<untrusted_source_code>` delimiters, validates strict CWE/JSON output with automatic corrective retries, and falls back smoothly if an OpenAI-compatible endpoint rejects `response_format: json_object`.

---

## Deterministic Layer & Docker Micro-Sandbox

- **Taxonomy & Merge Engine (`taxonomy.py`, `merge.py`, `matcher.py`):** Maps tool rule IDs to canonical MITRE CWE and OWASP categories, collapses duplicate static alerts (keeping `max_severity`), pairs static vs. AI findings within the same enclosing symbol or `±5` lines (`LINE_WINDOW=5`), and preserves auditor `dismissed` decisions by fingerprint across rescans.
- **5D Quality Scorecard (`scorecard/calculators/engine.py`):** Computes `(Security + Maintainability + Efficiency + Architecture + Edge-Case Handling) / 5` deterministically (`0–100`), exempting dismissed and unproven `pending_proof` findings from Security penalties.
- **Optional Docker Micro-Sandbox (`apps/sandbox/runner.py`):** Executes AI-generated `pytest`/`jest` exploit harnesses inside ephemeral containers with `network_disabled=True` (`--network none`), read-only `/sandbox/work` mount, `512m` RAM & equal swap limit, `pids_limit=128`, `cap_drop=["ALL"]`, `no-new-privileges:true`, `64m` `noexec` `/tmp` tmpfs, and a `10s` timeout. **Docker is optional** — when absent on a host, scans and AST-validated patching continue seamlessly (`sandbox_skipped`).

---

## Repository Layout

```text
backend/                    Django + DRF + Celery pipeline, desktop_server.py, build_desktop.spec
  apps/accounts/            Unified local session & PBKDF2 App Lock middleware/views
  apps/submissions/         Multi-channel ingestion, AST parsing, Celery scan pipeline, SSE events
  apps/static_crosscheck/   Offline Bandit, Semgrep, ESLint runners & CWE/OWASP taxonomy
  apps/ai_reasoning/        Hybrid AI config/client, chunking, secret redaction, schema validation
  apps/merge_engine/        Static deduplication & AI-vs-static confidence reconciler
  apps/sandbox/             Harness synthesis & hardened Docker micro-sandbox runner
  apps/remediation/         Verbatim search-and-replace patch generator, AST validator & batch repair
  apps/scorecard/           Deterministic 5-dimension quality calculator
frontend/                   React + TypeScript + Tailwind + Framer Motion UI (local bundled fonts)
src-tauri/                  Tauri v2 Windows desktop wrapper (Rust + WebView2)
infra/                      Docker Compose stack & isolated sandbox runner images
docs/                       Architecture & phase documentation
sample_vulnerable_project/  Sample multi-language vulnerable codebase for testing & demos
```

---

## Quick Start (Windows Desktop App)

1. *(Optional, for offline AI)* Install **Ollama** and pull a coding model:
   ```powershell
   ollama pull qwen2.5-coder:7b
   ```
2. Build the standalone Windows `.exe`, NSIS installer, and `.msi` bundle:
   ```powershell
   .\build_windows_app.ps1
   ```
   Outputs are written to `src-tauri\target\release\securecode-ai.exe` and `src-tauri\target\release\bundle\`.
3. Launch `securecode-ai.exe`, walk through the intro & optional **App Lock** setup, and configure your local or cloud model in **AI Settings**.

---

## Development Mode

### Backend
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
cd backend
python manage.py migrate
python manage.py runserver 127.0.0.1:8000
```

### Frontend
```powershell
cd frontend
npm install
npm run dev
```

Or launch both together with `.\start_all.ps1`.

---

## Core API Endpoints

- **Auth & App Lock:** `GET /api/auth/session`, `GET /api/auth/lock/status`, `POST /api/auth/lock/setup`, `POST /api/auth/lock/unlock`, `POST /api/auth/lock/lock`, `POST /api/auth/lock/remove`
- **Hybrid AI Config:** `GET/POST /api/ai/settings`, `GET /api/ai/local-models`, `POST /api/ai/models`, `POST /api/ai/test`
- **Submissions & Pipeline:** `GET/POST /api/submissions`, `GET /api/submissions/:id`, `GET /api/submissions/:id/events` (SSE), `GET /api/submissions/:id/findings`, `GET /api/submissions/:id/export` (ZIP)
- **Remediation & Verification:** `POST /api/findings/:id/remediate`, `POST /api/findings/:id/apply`, `POST /api/submissions/:id/remediate-all`, `POST /api/findings/:id/dismiss`

---

## Running Tests

```powershell
# Backend full suite
cd backend
..\.venv\Scripts\python.exe manage.py test

# Frontend typecheck & client tests
cd frontend
npx tsc --noEmit
node --test tests/client.test.mjs
```

Real container isolation tests (requires Docker daemon and built runner images):
```bash
docker compose -f infra/docker-compose.yml --profile sandbox build
SANDBOX_DOCKER_TESTS=1 python manage.py test apps.sandbox
```
