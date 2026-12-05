export type UserRole = "developer" | "security_lead" | "hiring_manager" | "educator";

export interface User {
  id: string;
  email: string;
  role: UserRole;
  full_name?: string;
  is_staff?: boolean;
}

export interface ScanEvent {
  id: string;
  stage: string;
  message: string;
  created_at: string;
}

export interface ArtifactSymbol {
  name: string;
  kind: string;
  start_line: number;
  end_line: number;
}

export interface ArtifactDetail {
  id: string;
  file_path: string;
  language: string;
  size_bytes: number;
  parse_ok: boolean;
  symbols: ArtifactSymbol[];
  content?: string;
}

export interface BatchRemediateResult {
  total_findings: number;
  patched_count: number;
  skipped_count: number;
  files_modified: string[];
  score_before: number | null;
  score_after: number | null;
  results: Array<{
    finding_id: string;
    cwe_id: string;
    file_path: string;
    status: "applied" | "skipped";
    patch_id?: string;
    patch_status?: string;
    reason?: string;
  }>;
}

export interface Submission {
  id: string;
  source_type: "snippet" | "upload" | "repo";
  language: string;
  status: "queued" | "analyzing" | "completed" | "failed";
  stage: string;
  repo_url?: string;
  created_at: string;
  updated_at: string;
  error_message?: string;
  events?: ScanEvent[];
  artifacts?: ArtifactDetail[];
  file_count?: number;
  finding_count?: number;
  composite_score?: number | null;
  artifacts_count?: number;
  findings_count?: number;
}

export interface SandboxRun {
  id: string;
  run_type: "exploit_proof" | "patch_verify" | "exploit_verify";
  language?: string;
  image?: string;
  test_harness_code?: string;
  verdict: "EXPLOIT_CONFIRMED" | "NOT_REPRODUCED" | "EXPLOIT_FAILED" | "PATCH_VERIFIED" | "TIMEOUT" | "ERROR";
  duration_ms: number;
  exit_code: number | null;
  stdout_logs: string;
  stderr_logs: string;
  error_message?: string;
  created_at: string;
}

export interface AuditSandboxHistoryItem {
  submission_id: string;
  title: string;
  language: string;
  source_type: string;
  status: string;
  created_at: string;
  total_findings: number;
  ai_only_count: number;
  verified_count: number;
  pending_proof_count: number;
  sandbox_outcome: "verified" | "ran" | "skipped" | "not_needed" | "in_progress";
  sandbox_summary: string;
  workflow_stages: Array<{
    stage: string;
    message: string;
    created_at: string;
  }>;
  runs: Array<{
    id: string;
    finding_cwe: string;
    target_file: string;
    run_type: string;
    verdict: string;
    duration_ms: number;
    stdout_logs: string;
    stderr_logs: string;
    created_at: string;
  }>;
  patch_verifications: Array<{
    id: string;
    finding_cwe: string;
    target_file: string;
    status: string;
    error_message: string;
    created_at: string;
  }>;
}

export interface SubmissionAnalytics {
  total_submissions: number;
  completed_submissions: number;
  avg_composite_score: number;
  total_findings: number;
  verified_patches: number;
  weekly_velocity: Array<{ week: string; opened: number; completed: number }>;
  recent_sandbox_runs: Array<{
    id: string;
    finding_cwe: string;
    target_file: string;
    run_type: string;
    verdict: string;
    duration_ms: number;
    stdout_logs: string;
    stderr_logs: string;
    created_at: string;
  }>;
  sandbox_status?: {
    available: boolean;
    reason: string;
  };
  audit_sandbox_history?: AuditSandboxHistoryItem[];
}

export interface Finding {
  id: string;
  submission: string;
  tool: string;
  rule_id: string;
  cwe_id: string;
  owasp_category: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  title: string;
  file_path: string;
  line_start: number;
  line_end: number;
  enclosing_symbol?: string;
  explanation: string;
  exploit_hypothesis?: string;
  source: "both" | "ai" | "static";
  confidence: "high" | "pending_proof" | "verified" | "unproven" | "low";
  dismissed: boolean;
  dismissed_note?: string;
  sandbox_runs?: SandboxRun[];
}

export interface Patch {
  id: string;
  finding_id?: string;
  finding?: string;
  cwe_id?: string;
  finding_title?: string;
  target_file?: string;
  search_block: string;
  replace_block: string;
  explanation: string;
  ast_valid: boolean;
  remediation_strategy: string;
  status: "generated" | "verified" | "failed";
  error_message?: string;
  sandbox_verdict?: string | null;
  created_at: string;
}

export interface RadarPoint {
  axis: string;
  score: number;
  benchmark: number;
}

export interface Scorecard {
  id: string;
  submission: string;
  composite_score: number;
  security_score: number;
  maintainability_score: number;
  efficiency_score: number;
  architecture_score: number;
  edge_case_score: number;
  radar_coordinates: RadarPoint[];
  rubric_summary: Record<string, any>;
  created_at: string;
  updated_at: string;
}

export type AIMode =
  | "auto"
  | "ollama"
  | "lmstudio"
  | "local"
  | "openai"
  | "anthropic"
  | "disabled";

export interface AISettings {
  mode: AIMode;
  ollama_base_url: string;
  ollama_model: string;
  lmstudio_base_url: string;
  lmstudio_model: string;
  local_base_url: string;
  local_model: string;
  openai_base_url: string;
  openai_model: string;
  anthropic_model: string;
  json_mode: boolean;
  max_tokens: number;
  timeout_seconds: number;
  has_openai_key: boolean;
  openai_key_masked: string;
  has_anthropic_key: boolean;
  anthropic_key_masked: string;
  has_local_key: boolean;
  active: {
    available: boolean;
    provider: string;
    model: string;
    is_offline: boolean;
    base_url: string;
  };
  recommended_offline_models: Array<{ id: string; label: string; vram: string }>;
  cloud_presets?: Record<string, { label: string; base_url: string; models: string[] }>;
  anthropic_models?: string[];
}

export interface FetchModelsResult {
  ok: boolean;
  models: string[];
  source: "live" | "preset";
  error: string;
}

export interface AppLockStatus {
  enabled: boolean;
  lock_on_startup: boolean;
  locked: boolean;
}

export interface LocalModelsDiscovery {
  ollama: {
    running: boolean;
    url: string;
    models: Array<{ id: string; size_gb?: number; parameter_size?: string }>;
    error: string;
  };
  lmstudio: {
    running: boolean;
    url: string;
    models: Array<{ id: string }>;
    error: string;
  };
  recommended_offline_models: Array<{ id: string; label: string; vram: string }>;
  cloud_presets?: Record<string, { label: string; base_url: string; models: string[] }>;
  anthropic_models?: string[];
}

export interface FetchModelsResult {
  ok: boolean;
  models: string[];
  source: "live" | "preset";
  error: string;
}

export interface AppLockStatus {
  enabled: boolean;
  lock_on_startup: boolean;
  locked: boolean;
}

export interface AITestResult {
  ok: boolean;
  provider: string;
  model: string;
  latency_ms?: number;
  reply_preview?: string;
  error?: string;
}
