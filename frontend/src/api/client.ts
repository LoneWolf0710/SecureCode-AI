import type {
  AIMode,
  AISettings,
  AITestResult,
  AppLockStatus,
  BatchRemediateResult,
  FetchModelsResult,
  Finding,
  LocalModelsDiscovery,
  Patch,
  ScanEvent,
  Scorecard,
  Submission,
  SubmissionAnalytics,
  User,
} from "../types";

const TOKEN_KEY = "securecode_token";
const REFRESH_KEY = "securecode_refresh";
const USER_KEY = "securecode_user";

export function getApiBase(): string {
  if (typeof window === "undefined") return "";
  const injected = (window as any).__SECURECODE_API_BASE__;
  return typeof injected === "string" ? injected.replace(/\/+$/, "") : "";
}

export function apiUrl(endpoint: string): string {
  if (/^https?:\/\//i.test(endpoint)) return endpoint;
  return `${getApiBase()}${endpoint}`;
}

export class ApiError extends Error {
  status: number;
  data?: any;

  constructor(status: number, message: string, data?: any) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.data = data;
  }
}

let inFlightRefresh: Promise<string | null> | null = null;

async function refreshAccessToken(): Promise<string | null> {
  if (inFlightRefresh) return inFlightRefresh;

  const refresh = localStorage.getItem(REFRESH_KEY);
  if (!refresh) return null;

  inFlightRefresh = (async () => {
    try {
      const res = await fetch(apiUrl("/api/auth/token/refresh"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh }),
      });
      if (!res.ok) return null;
      const data = await res.json();
      if (data.access) {
        localStorage.setItem(TOKEN_KEY, data.access);
        if (data.refresh) {
          localStorage.setItem(REFRESH_KEY, data.refresh);
        }
        return data.access as string;
      }
      return null;
    } catch {
      return null;
    } finally {
      inFlightRefresh = null;
    }
  })();

  return inFlightRefresh;
}

async function request<T>(
  endpoint: string,
  options: RequestInit = {}
): Promise<T> {
  const token = localStorage.getItem(TOKEN_KEY);
  const headers = new Headers(options.headers || {});

  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  if (!(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const isBatchOrScan =
    options.body instanceof FormData ||
    endpoint.includes("/remediate-all") ||
    (endpoint === "/api/submissions" && (options.method || "GET").toUpperCase() === "POST");
  const isAiAction =
    endpoint.includes("/remediate") ||
    endpoint.includes("/apply") ||
    endpoint.includes("/ai/test") ||
    endpoint.includes("/scorecard");
  const timeoutMs = isBatchOrScan ? 600000 : isAiAction ? 300000 : 30000;
  const controller = new AbortController();
  const timeoutId = setTimeout(
    () => controller.abort(new Error(`Timed out after ${Math.round(timeoutMs / 1000)}s`)),
    timeoutMs
  );

  let response: Response;
  try {
    response = await fetch(apiUrl(endpoint), {
      ...options,
      headers,
      signal: controller.signal,
    });
  } catch (netErr: any) {
    if (controller.signal.aborted || netErr?.name === "AbortError") {
      throw new ApiError(
        408,
        `Operation timed out after ${Math.round(timeoutMs / 1000)}s while waiting for the local AI/analysis engine. If using a large local Ollama/LM Studio model, ensure it is loaded and try again.`
      );
    }
    const targetLabel = getApiBase() || (typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:8000");
    throw new ApiError(
      0,
      `Connection error: Unable to reach backend server at ${targetLabel} (${netErr?.message || netErr})`
    );
  } finally {
    clearTimeout(timeoutId);
  }

  // Refresh expired JWT access token without altering user identity
  if (
    response.status === 401 &&
    !endpoint.includes("/api/auth/login") &&
    !endpoint.includes("/api/auth/token/refresh")
  ) {
    const newAccessToken = await refreshAccessToken();
    if (newAccessToken) {
      const retryHeaders = new Headers(options.headers || {});
      retryHeaders.set("Authorization", `Bearer ${newAccessToken}`);
      if (!(options.body instanceof FormData) && !retryHeaders.has("Content-Type")) {
        retryHeaders.set("Content-Type", "application/json");
      }
      response = await fetch(apiUrl(endpoint), {
        ...options,
        headers: retryHeaders,
      });
    } else {
      localStorage.removeItem(TOKEN_KEY);
      localStorage.removeItem(REFRESH_KEY);
      localStorage.removeItem(USER_KEY);
      window.dispatchEvent(new CustomEvent("auth:unauthorized"));
    }
  }

  let rawText = "";
  try {
    rawText = await response.text();
  } catch {
    // Stream read failure
  }

  let parsedData: any = null;
  if (rawText) {
    try {
      parsedData = JSON.parse(rawText);
    } catch {
      parsedData = rawText;
    }
  }

  if (!response.ok) {
    if (response.status === 423 && typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent("app:locked"));
    }
    let msg = `Request failed with status ${response.status}`;
    if (parsedData && typeof parsedData === "object") {
      msg = parsedData.detail || parsedData.message || parsedData.error || msg;
    } else if (typeof parsedData === "string" && parsedData.trim()) {
      msg = parsedData;
    }

    if (
      (response.status === 500 || response.status === 502 || response.status === 504) &&
      (!msg || msg.includes("502") || msg.includes("Bad Gateway") || msg.includes("ECONNREFUSED"))
    ) {
      const targetLabel =
        getApiBase() ||
        (typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:8000");
      msg = `Backend server unreachable at ${targetLabel} (HTTP ${response.status}). Check that the local backend process is running.`;
    }

    throw new ApiError(response.status, msg, parsedData);
  }

  if (response.status === 204 || !rawText) {
    return {} as T;
  }

  return (parsedData !== null ? parsedData : {}) as T;
}

export const api = {
  auth: {
    async login(email: string, password: string): Promise<{ access: string; user: User }> {
      const data = await request<{ access: string; refresh?: string }>("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      localStorage.setItem(TOKEN_KEY, data.access);
      if (data.refresh) {
        localStorage.setItem(REFRESH_KEY, data.refresh);
      }
      const user = await api.auth.me();
      localStorage.setItem(USER_KEY, JSON.stringify(user));
      return { access: data.access, user };
    },
    async ensureLocalSession(): Promise<{ access: string; user: User }> {
      const data = await request<{ access: string; refresh?: string; user: User }>(
        "/api/auth/session",
        { method: "POST" }
      );
      localStorage.setItem(TOKEN_KEY, data.access);
      if (data.refresh) {
        localStorage.setItem(REFRESH_KEY, data.refresh);
      }
      if (data.user) {
        localStorage.setItem(USER_KEY, JSON.stringify(data.user));
      }
      return { access: data.access, user: data.user };
    },
    async loginDemo(): Promise<{ access: string; user: User }> {
      return await api.auth.ensureLocalSession();
    },
    logout() {
      localStorage.removeItem(TOKEN_KEY);
      localStorage.removeItem(REFRESH_KEY);
      localStorage.removeItem(USER_KEY);
    },
    async me(): Promise<User> {
      return request<User>("/api/auth/me");
    },
    getStoredUser(): User | null {
      const u = localStorage.getItem(USER_KEY);
      if (!u) return null;
      try {
        return JSON.parse(u);
      } catch {
        return null;
      }
    },
    getToken(): string | null {
      return localStorage.getItem(TOKEN_KEY);
    },
  },

  submissions: {
    async list(): Promise<Submission[]> {
      const res = await request<any>("/api/submissions");
      return Array.isArray(res) ? res : res.results || [];
    },
    async analytics(): Promise<SubmissionAnalytics> {
      return request<SubmissionAnalytics>("/api/submissions/analytics");
    },
    async get(id: string): Promise<Submission> {
      return request<Submission>(`/api/submissions/${id}`);
    },
    async delete(id: string): Promise<void> {
      await request<void>(`/api/submissions/${id}`, { method: "DELETE" });
    },
    async exportZip(id: string): Promise<Blob> {
      const token = localStorage.getItem(TOKEN_KEY);
      const res = await fetch(apiUrl(`/api/submissions/${id}/export`), {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!res.ok) {
        throw new ApiError(res.status, `Export failed (${res.status})`);
      }
      return await res.blob();
    },
    async createSnippet(code: string, language: string, filename?: string): Promise<Submission> {
      return request<Submission>("/api/submissions", {
        method: "POST",
        body: JSON.stringify({
          source_type: "snippet",
          language,
          code,
          filename: filename || (language === "python" ? "snippet.py" : "snippet.js"),
        }),
      });
    },
    async createRepo(repoUrl: string): Promise<Submission> {
      const formData = new FormData();
      formData.append("repo_url", repoUrl);
      return request<Submission>("/api/submissions", {
        method: "POST",
        body: formData,
      });
    },
    async createUpload(file: File): Promise<Submission> {
      const formData = new FormData();
      formData.append("file", file);
      return request<Submission>("/api/submissions", {
        method: "POST",
        body: formData,
      });
    },
    async createMultiUpload(files: File[], projectName?: string): Promise<Submission> {
      const formData = new FormData();
      if (projectName) formData.append("project_name", projectName);
      files.forEach((f, idx) => {
        const rel = (f as any).webkitRelativePath || f.name;
        formData.append(`file_${idx}`, f, rel);
      });
      return request<Submission>("/api/submissions", {
        method: "POST",
        body: formData,
      });
    },
    async createLocalFolder(localPath: string, projectName?: string): Promise<Submission> {
      return request<Submission>("/api/submissions", {
        method: "POST",
        body: JSON.stringify({
          local_path: localPath,
          project_name: projectName || "",
        }),
      });
    },
    async getScorecard(id: string): Promise<Scorecard> {
      return request<Scorecard>(`/api/submissions/${id}/scorecard`);
    },
    async recomputeScorecard(id: string): Promise<Scorecard> {
      return request<Scorecard>(`/api/submissions/${id}/scorecard`, {
        method: "POST",
      });
    },
    async remediateAll(id: string, verify: boolean = true): Promise<BatchRemediateResult> {
      return request<BatchRemediateResult>(`/api/submissions/${id}/remediate-all`, {
        method: "POST",
        body: JSON.stringify({ verify }),
      });
    },
    connectEvents(
      submissionId: string,
      callbacks: {
        onStage?: (event: ScanEvent) => void;
        onComplete?: (status: string, error?: string) => void;
        onError?: (err: any) => void;
      }
    ): () => void {
      const token = api.auth.getToken();
      const url = apiUrl(
        `/api/submissions/${submissionId}/events${
          token ? `?token=${encodeURIComponent(token)}` : ""
        }`
      );
      const es = new EventSource(url);

      es.addEventListener("stage", (e: MessageEvent) => {
        try {
          const data = JSON.parse(e.data);
          callbacks.onStage?.(data);
        } catch (err) {
          console.error("Failed to parse SSE stage data", err);
        }
      });

      const handleTerminal = (e: MessageEvent) => {
        try {
          const data = JSON.parse(e.data);
          callbacks.onComplete?.(data.status, data.error_message);
        } catch {
          callbacks.onComplete?.("completed");
        }
        es.close();
      };

      es.addEventListener("completed", handleTerminal);
      es.addEventListener("failed", handleTerminal);

      es.onerror = (err) => {
        callbacks.onError?.(err);
        es.close();
      };

      return () => es.close();
    },
  },

  findings: {
    async list(
      submissionId: string,
      filters: { source?: string; confidence?: string; severity?: string } = {}
    ): Promise<Finding[]> {
      const params = new URLSearchParams();
      if (filters.source) params.set("source", filters.source);
      if (filters.confidence) params.set("confidence", filters.confidence);
      if (filters.severity) params.set("severity", filters.severity);
      const query = params.toString() ? `?${params.toString()}` : "";
      const res = await request<any>(`/api/submissions/${submissionId}/findings${query}`);
      return Array.isArray(res) ? res : res.results || [];
    },
    async get(id: string): Promise<Finding> {
      return request<Finding>(`/api/findings/${id}`);
    },
    async dismiss(id: string, note: string): Promise<Finding> {
      return request<Finding>(`/api/findings/${id}/dismiss`, {
        method: "POST",
        body: JSON.stringify({ note }),
      });
    },
    async remediate(id: string): Promise<Patch> {
      return request<Patch>(`/api/findings/${id}/remediate`, {
        method: "POST",
      });
    },
    async applyPatch(
      findingId: string,
      patchId?: string
    ): Promise<{ applied: boolean; target_file: string; composite_score: number | null; rescan: boolean }> {
      return request(`/api/findings/${findingId}/apply`, {
        method: "POST",
        body: JSON.stringify(patchId ? { patch_id: patchId } : {}),
      });
    },
    async getPatches(id: string): Promise<Patch[]> {
      const res = await request<any>(`/api/findings/${id}/patches`);
      return Array.isArray(res) ? res : res.results || [];
    },
  },

  ai: {
    async getSettings(): Promise<AISettings> {
      return request<AISettings>("/api/ai/settings");
    },
    async saveSettings(payload: Record<string, any>): Promise<AISettings> {
      return request<AISettings>("/api/ai/settings", {
        method: "PUT",
        body: JSON.stringify(payload),
      });
    },
    async discoverLocalModels(ollamaUrl?: string, lmstudioUrl?: string): Promise<LocalModelsDiscovery> {
      const params = new URLSearchParams();
      if (ollamaUrl) params.set("ollama_url", ollamaUrl);
      if (lmstudioUrl) params.set("lmstudio_url", lmstudioUrl);
      const q = params.toString() ? `?${params.toString()}` : "";
      return request<LocalModelsDiscovery>(`/api/ai/local-models${q}`);
    },
    async fetchModels(mode: AIMode | string, baseUrl?: string, apiKey?: string): Promise<FetchModelsResult> {
      return request<FetchModelsResult>("/api/ai/models", {
        method: "POST",
        body: JSON.stringify({
          mode,
          base_url: baseUrl || "",
          api_key: apiKey || "",
        }),
      });
    },
    async testConnection(override?: Record<string, any>): Promise<AITestResult> {
      return request<AITestResult>("/api/ai/test", {
        method: "POST",
        body: JSON.stringify(override || {}),
      });
    },
  },

  lock: {
    async getStatus(): Promise<AppLockStatus> {
      return request<AppLockStatus>("/api/auth/lock");
    },
    async setup(payload: {
      enabled: boolean;
      password?: string;
      current_password?: string;
      lock_on_startup?: boolean;
    }): Promise<AppLockStatus> {
      return request<AppLockStatus>("/api/auth/lock/setup", {
        method: "POST",
        body: JSON.stringify(payload),
      });
    },
    async lock(): Promise<AppLockStatus> {
      return request<AppLockStatus>("/api/auth/lock/lock", {
        method: "POST",
      });
    },
    async unlock(password: string): Promise<AppLockStatus & { unlocked: boolean; access?: string; user?: User }> {
      const res = await request<AppLockStatus & { unlocked: boolean; access?: string; refresh?: string; user?: User }>(
        "/api/auth/lock/unlock",
        {
          method: "POST",
          body: JSON.stringify({ password }),
        }
      );
      if (res.access) localStorage.setItem(TOKEN_KEY, res.access);
      if (res.refresh) localStorage.setItem(REFRESH_KEY, res.refresh);
      if (res.user) localStorage.setItem(USER_KEY, JSON.stringify(res.user));
      return res;
    },
  },
};
