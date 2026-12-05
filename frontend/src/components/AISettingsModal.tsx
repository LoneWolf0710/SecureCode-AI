import React, { useEffect, useMemo, useState } from "react";
import {
  X,
  Cpu,
  Cloud,
  HardDrive,
  RefreshCw,
  CheckCircle2,
  AlertCircle,
  Loader2,
  ShieldOff,
  Terminal,
  Zap,
  DownloadCloud,
} from "lucide-react";
import { api } from "../api/client";
import { AIMode, AISettings, AITestResult, LocalModelsDiscovery } from "../types";
import { Button } from "@/components/ui/button";

interface AISettingsModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSaved?: (settings: AISettings) => void;
}

const DEFAULT_CLOUD_PRESETS: Record<string, { label: string; base_url: string; models: string[] }> = {
  openrouter: {
    label: "OpenRouter",
    base_url: "https://openrouter.ai/api/v1",
    models: [
      "nvidia/nemotron-3.5-super-vl:free",
      "qwen/qwen3-coder:free",
      "deepseek/deepseek-chat-v3-0324:free",
      "meta-llama/llama-3.3-70b-instruct:free",
      "anthropic/claude-3.5-sonnet",
      "openai/gpt-4o",
    ],
  },
  openai: {
    label: "OpenAI",
    base_url: "https://api.openai.com/v1",
    models: ["gpt-4o", "gpt-4o-mini", "gpt-4.1", "gpt-4.1-mini", "o3-mini"],
  },
  nvidia: {
    label: "NVIDIA NIM",
    base_url: "https://integrate.api.nvidia.com/v1",
    models: [
      "nvidia/nemotron-3.5-bolt-e4b",
      "nvidia/nemotron-3.5-lightning-30b-a3b",
      "nvidia/nemotron-3.5-super-vl-120b-a12b",
      "mistralai/mistral-large-4-1t-a52b",
    ],
  },
  groq: {
    label: "Groq",
    base_url: "https://api.groq.com/openai/v1",
    models: [
      "llama-3.3-70b-versatile",
      "qwen-2.5-coder-32b",
      "deepseek-r1-distill-llama-70b",
    ],
  },
};

const DEFAULT_ANTHROPIC_MODELS = [
  "claude-sonnet-4-20250514",
  "claude-3-7-sonnet-latest",
  "claude-3-5-sonnet-latest",
  "claude-3-5-haiku-latest",
];

const CUSTOM_SENTINEL = "__custom__";

export const AISettingsModal: React.FC<AISettingsModalProps> = ({
  isOpen,
  onClose,
  onSaved,
}) => {
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [fetchingModels, setFetchingModels] = useState(false);
  const [testing, setTesting] = useState(false);

  const [settings, setSettings] = useState<AISettings | null>(null);
  const [discovery, setDiscovery] = useState<LocalModelsDiscovery | null>(null);
  const [fetchedModels, setFetchedModels] = useState<Record<string, string[]>>({});
  const [fetchHint, setFetchHint] = useState<string | null>(null);
  const [customModelMode, setCustomModelMode] = useState(false);
  const [testResult, setTestResult] = useState<AITestResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState(false);

  // Editable form state
  const [mode, setMode] = useState<AIMode>("ollama");
  const [ollamaUrl, setOllamaUrl] = useState("http://127.0.0.1:11434");
  const [ollamaModel, setOllamaModel] = useState("qwen2.5-coder:7b");
  const [lmstudioUrl, setLmstudioUrl] = useState("http://127.0.0.1:1234");
  const [lmstudioModel, setLmstudioModel] = useState("local-model");
  const [localUrl, setLocalUrl] = useState("http://127.0.0.1:8080/v1");
  const [localModel, setLocalModel] = useState("local-model");
  const [openaiBaseUrl, setOpenaiBaseUrl] = useState("https://openrouter.ai/api/v1");
  const [openaiModel, setOpenaiModel] = useState("nvidia/nemotron-3.5-super-vl:free");
  const [openaiKey, setOpenaiKey] = useState("");
  const [anthropicModel, setAnthropicModel] = useState("claude-3-5-sonnet-latest");
  const [anthropicKey, setAnthropicKey] = useState("");
  const [jsonMode, setJsonMode] = useState(true);
  const [maxTokens, setMaxTokens] = useState(4096);

  const cloudPresets = settings?.cloud_presets || DEFAULT_CLOUD_PRESETS;

  const loadAll = async () => {
    setLoading(true);
    setError(null);
    setFetchHint(null);
    try {
      const [cfg, local] = await Promise.all([
        api.ai.getSettings(),
        api.ai.discoverLocalModels().catch(() => null),
      ]);
      setSettings(cfg);
      setMode(cfg.mode);
      setOllamaUrl(cfg.ollama_base_url);
      setOllamaModel(cfg.ollama_model);
      setLmstudioUrl(cfg.lmstudio_base_url);
      setLmstudioModel(cfg.lmstudio_model || "local-model");
      setLocalUrl(cfg.local_base_url);
      setLocalModel(cfg.local_model || "local-model");
      setOpenaiBaseUrl(cfg.openai_base_url);
      setOpenaiModel(cfg.openai_model);
      setAnthropicModel(cfg.anthropic_model);
      setJsonMode(cfg.json_mode);
      setMaxTokens(cfg.max_tokens);
      setOpenaiKey("");
      setAnthropicKey("");
      if (local) setDiscovery(local);
    } catch (err: any) {
      setError(err.message || "Failed to load AI engine settings");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (isOpen) {
      setTestResult(null);
      setSavedNotice(false);
      setCustomModelMode(false);
      loadAll();
    }
  }, [isOpen]);

  // Compute dropdown options per active mode without forcing user to type
  const modelOptions = useMemo(() => {
    const dedupe = (arr: string[]) => Array.from(new Set(arr.filter(Boolean)));
    if (mode === "ollama") {
      const live = (discovery?.ollama.models || []).map((m) => m.id);
      const recs = (settings?.recommended_offline_models || []).map((m) => m.id);
      return dedupe([...live, ...(fetchedModels.ollama || []), ...recs, ollamaModel]);
    }
    if (mode === "lmstudio") {
      const live = (discovery?.lmstudio.models || []).map((m) => m.id);
      return dedupe([...live, ...(fetchedModels.lmstudio || []), "local-model", lmstudioModel]);
    }
    if (mode === "local") {
      return dedupe([...(fetchedModels.local || []), "local-model", localModel]);
    }
    if (mode === "anthropic") {
      const baseList = settings?.anthropic_models || DEFAULT_ANTHROPIC_MODELS;
      return dedupe([...(fetchedModels.anthropic || []), ...baseList, anthropicModel]);
    }
    if (mode === "openai") {
      const matched = Object.values(cloudPresets).find((p) =>
        openaiBaseUrl.toLowerCase().includes(p.base_url.replace("https://", "").toLowerCase())
      );
      const presetModels = matched?.models || cloudPresets.openai.models;
      return dedupe([...(fetchedModels[`openai:${openaiBaseUrl}`] || []), ...presetModels, openaiModel]);
    }
    return [];
  }, [
    mode,
    discovery,
    settings,
    fetchedModels,
    cloudPresets,
    ollamaModel,
    lmstudioModel,
    localModel,
    openaiBaseUrl,
    openaiModel,
    anthropicModel,
  ]);

  const currentModel =
    mode === "ollama"
      ? ollamaModel
      : mode === "lmstudio"
      ? lmstudioModel
      : mode === "local"
      ? localModel
      : mode === "anthropic"
      ? anthropicModel
      : openaiModel;

  const setCurrentModel = (val: string) => {
    if (mode === "ollama") setOllamaModel(val);
    else if (mode === "lmstudio") setLmstudioModel(val);
    else if (mode === "local") setLocalModel(val);
    else if (mode === "anthropic") setAnthropicModel(val);
    else setOpenaiModel(val);
  };

  if (!isOpen) return null;

  const handleScanLocal = async () => {
    setScanning(true);
    setFetchHint(null);
    try {
      const res = await api.ai.discoverLocalModels(ollamaUrl, lmstudioUrl);
      setDiscovery(res);
      if (mode === "ollama" && res.ollama.running && res.ollama.models.length > 0) {
        if (!res.ollama.models.some((m) => m.id === ollamaModel)) {
          setOllamaModel(res.ollama.models[0].id);
        }
      }
      if (mode === "lmstudio" && res.lmstudio.running && res.lmstudio.models.length > 0) {
        setLmstudioModel(res.lmstudio.models[0].id);
      }
    } catch (err: any) {
      setError(err.message || "Failed to scan local servers");
    } finally {
      setScanning(false);
    }
  };

  const handleFetchModels = async () => {
    setFetchingModels(true);
    setFetchHint(null);
    setError(null);
    try {
      const base =
        mode === "ollama"
          ? ollamaUrl
          : mode === "lmstudio"
          ? lmstudioUrl
          : mode === "local"
          ? localUrl
          : mode === "openai"
          ? openaiBaseUrl
          : "";
      const key = mode === "anthropic" ? anthropicKey : mode === "openai" ? openaiKey : "";
      const res = await api.ai.fetchModels(mode, base, key);
      const cacheKey = mode === "openai" ? `openai:${openaiBaseUrl}` : mode;
      if (res.models.length > 0) {
        setFetchedModels((prev) => ({ ...prev, [cacheKey]: res.models }));
        if (!res.models.includes(currentModel)) {
          setCurrentModel(res.models[0]);
        }
      }
      if (res.ok && res.source === "live") {
        setFetchHint(`Loaded ${res.models.length} live model(s) from provider`);
      } else if (res.error) {
        setFetchHint(`Using curated presets (${res.error})`);
      }
    } catch (err: any) {
      setError(err.message || "Failed to fetch models");
    } finally {
      setFetchingModels(false);
    }
  };

  const buildPayload = () => {
    const payload: Record<string, any> = {
      mode,
      ollama_base_url: ollamaUrl,
      ollama_model: ollamaModel,
      lmstudio_base_url: lmstudioUrl,
      lmstudio_model: lmstudioModel,
      local_base_url: localUrl,
      local_model: localModel,
      openai_base_url: openaiBaseUrl,
      openai_model: openaiModel,
      anthropic_model: anthropicModel,
      json_mode: jsonMode,
      max_tokens: maxTokens,
    };
    if (openaiKey.trim()) payload.openai_api_key = openaiKey.trim();
    if (anthropicKey.trim()) payload.anthropic_api_key = anthropicKey.trim();
    return payload;
  };

  const handleTest = async () => {
    setTesting(true);
    setTestResult(null);
    setError(null);
    try {
      const res = await api.ai.testConnection(buildPayload());
      setTestResult(res);
    } catch (err: any) {
      setError(err.message || "Connection test failed");
    } finally {
      setTesting(false);
    }
  };

  const handleSave = async () => {
    setSaving(true);
    setError(null);
    setSavedNotice(false);
    try {
      const updated = await api.ai.saveSettings(buildPayload());
      setSettings(updated);
      setOpenaiKey("");
      setAnthropicKey("");
      setSavedNotice(true);
      onSaved?.(updated);
    } catch (err: any) {
      setError(err.message || "Failed to save AI settings");
    } finally {
      setSaving(false);
    }
  };

  const isOfflineMode = mode === "ollama" || mode === "lmstudio" || mode === "local";

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm">
      <div className="hope-card max-w-2xl w-full max-h-[90vh] flex flex-col overflow-hidden shadow-2xl">
        {/* Header */}
        <div className="px-5 py-4 hope-header-gradient text-white flex items-center justify-between shrink-0">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-white/15 flex items-center justify-center">
              <Cpu className="w-4 h-4 text-[#85F4FA]" />
            </div>
            <div>
              <h3 className="font-bold font-display text-sm">AI Engine &amp; Offline Model Setup</h3>
              <p className="text-[11px] text-white/80">
                Pick from local offline models (Ollama / LM Studio) or cloud APIs (OpenRouter / OpenAI / Claude)
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-white/80 hover:text-white hover:bg-white/15 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="p-5 space-y-5 overflow-y-auto">
          {loading ? (
            <div className="py-12 flex items-center justify-center gap-2 text-xs text-muted-foreground">
              <Loader2 className="w-4 h-4 animate-spin text-primary" />
              <span>Loading AI engine configuration...</span>
            </div>
          ) : (
            <>
              {error && (
                <div className="p-3 rounded-lg bg-destructive/10 border border-destructive/25 text-destructive text-xs flex items-center gap-2">
                  <AlertCircle className="w-4 h-4 shrink-0" />
                  <span>{error}</span>
                </div>
              )}

              {/* Mode Selector Grid */}
              <div>
                <div className="flex items-center justify-between mb-2">
                  <label className="text-xs font-semibold text-foreground">Execution Mode</label>
                  {settings?.active && (
                    <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-secondary text-primary">
                      Active: {settings.active.provider}
                      {settings.active.model ? ` (${settings.active.model})` : ""}
                    </span>
                  )}
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                  {[
                    { id: "ollama", label: "Ollama (Offline)", icon: HardDrive, sub: "Zero-cost local LLM" },
                    { id: "lmstudio", label: "LM Studio (Offline)", icon: HardDrive, sub: "Local GUI server" },
                    { id: "local", label: "Custom Local URL", icon: Terminal, sub: "llama.cpp / vLLM" },
                    { id: "openai", label: "OpenRouter / OpenAI", icon: Cloud, sub: "Cloud API key" },
                    { id: "anthropic", label: "Anthropic Claude", icon: Cloud, sub: "Claude API key" },
                    { id: "disabled", label: "Static-Only Mode", icon: ShieldOff, sub: "100% deterministic" },
                  ].map((item) => {
                    const Icon = item.icon;
                    const active = mode === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => {
                          setMode(item.id as AIMode);
                          setCustomModelMode(false);
                          setFetchHint(null);
                        }}
                        className={`p-2.5 rounded-xl border text-left transition-all ${
                          active
                            ? "border-[#3A57E8] bg-secondary/70 ring-2 ring-primary/20"
                            : "border-border bg-card hover:border-primary/40"
                        }`}
                      >
                        <div className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                          <Icon className={`w-3.5 h-3.5 ${active ? "text-primary" : "text-muted-foreground"}`} />
                          <span>{item.label}</span>
                        </div>
                        <div className="text-[10px] text-muted-foreground mt-0.5">{item.sub}</div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Offline Discovery Box */}
              {isOfflineMode && (
                <div className="p-3.5 rounded-xl border border-border bg-muted/20 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <h4 className="text-xs font-semibold text-foreground">Local Runtime Auto-Detection</h4>
                      <p className="text-[11px] text-muted-foreground">
                        Detects installed models on Ollama (port 11434) and LM Studio (port 1234)
                      </p>
                    </div>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={handleScanLocal}
                      disabled={scanning}
                      className="h-8 text-xs gap-1.5"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${scanning ? "animate-spin" : ""}`} />
                      <span>Scan Local</span>
                    </Button>
                  </div>

                  <div className="grid sm:grid-cols-2 gap-2.5 text-xs">
                    <div className="p-2.5 rounded-lg bg-card border border-border">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold">Ollama</span>
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                            discovery?.ollama.running
                              ? "bg-[#1AA053]/15 text-[#1AA053]"
                              : "bg-muted text-muted-foreground"
                          }`}
                        >
                          {discovery?.ollama.running
                            ? `Running (${discovery.ollama.models.length} models)`
                            : "Not running"}
                        </span>
                      </div>
                      {discovery?.ollama.running && discovery.ollama.models.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5 mt-2">
                          {discovery.ollama.models.map((m) => (
                            <button
                              key={m.id}
                              type="button"
                              onClick={() => {
                                setMode("ollama");
                                setOllamaModel(m.id);
                                setCustomModelMode(false);
                              }}
                              className={`px-2 py-0.5 rounded-md text-[11px] font-mono border transition-colors ${
                                mode === "ollama" && ollamaModel === m.id
                                  ? "bg-[#3A57E8] text-white border-[#3A57E8]"
                                  : "bg-secondary/60 text-foreground border-border hover:border-primary"
                              }`}
                            >
                              {m.id}
                            </button>
                          ))}
                        </div>
                      ) : (
                        <p className="text-[10px] text-muted-foreground mt-1.5 font-mono">
                          Install Ollama &amp; run: ollama pull qwen2.5-coder:7b
                        </p>
                      )}
                    </div>

                    <div className="p-2.5 rounded-lg bg-card border border-border">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold">LM Studio</span>
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                            discovery?.lmstudio.running
                              ? "bg-[#1AA053]/15 text-[#1AA053]"
                              : "bg-muted text-muted-foreground"
                          }`}
                        >
                          {discovery?.lmstudio.running
                            ? `Running (${discovery.lmstudio.models.length} models)`
                            : "Not running"}
                        </span>
                      </div>
                      {discovery?.lmstudio.running && discovery.lmstudio.models.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5 mt-2">
                          {discovery.lmstudio.models.map((m) => (
                            <button
                              key={m.id}
                              type="button"
                              onClick={() => {
                                setMode("lmstudio");
                                setLmstudioModel(m.id);
                                setCustomModelMode(false);
                              }}
                              className={`px-2 py-0.5 rounded-md text-[11px] font-mono border transition-colors ${
                                mode === "lmstudio" && lmstudioModel === m.id
                                  ? "bg-[#3A57E8] text-white border-[#3A57E8]"
                                  : "bg-secondary/60 text-foreground border-border hover:border-primary"
                              }`}
                            >
                              {m.id}
                            </button>
                          ))}
                        </div>
                      ) : (
                        <p className="text-[10px] text-muted-foreground mt-1.5">
                          Start Local Server in LM Studio on port 1234
                        </p>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {/* Cloud Provider Quick Presets */}
              {mode === "openai" && (
                <div className="space-y-3">
                  <div>
                    <label className="block text-xs font-medium text-muted-foreground mb-1.5">
                      Cloud Provider Preset
                    </label>
                    <div className="flex flex-wrap gap-1.5">
                      {Object.entries(cloudPresets).map(([key, preset]) => {
                        const selected = openaiBaseUrl
                          .toLowerCase()
                          .includes(preset.base_url.replace("https://", "").toLowerCase());
                        return (
                          <button
                            key={key}
                            type="button"
                            onClick={() => {
                              setOpenaiBaseUrl(preset.base_url);
                              if (preset.models.length > 0) {
                                setOpenaiModel(preset.models[0]);
                              }
                              setCustomModelMode(false);
                              setFetchHint(null);
                            }}
                            className={`px-2.5 py-1 rounded-lg text-xs font-medium border transition-colors ${
                              selected
                                ? "bg-[#3A57E8] text-white border-[#3A57E8]"
                                : "bg-card text-foreground border-border hover:border-primary"
                            }`}
                          >
                            {preset.label}
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  <div className="grid sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-muted-foreground mb-1">
                        API Base URL
                      </label>
                      <input
                        type="text"
                        value={openaiBaseUrl}
                        onChange={(e) => setOpenaiBaseUrl(e.target.value)}
                        className="w-full bg-background border border-border rounded-lg px-3 py-2 text-xs font-mono"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-muted-foreground mb-1">
                        API Key {settings?.has_openai_key ? `(Saved: ${settings.openai_key_masked})` : ""}
                      </label>
                      <input
                        type="password"
                        value={openaiKey}
                        onChange={(e) => setOpenaiKey(e.target.value)}
                        placeholder={
                          settings?.has_openai_key
                            ? "Saved key active (paste to replace)"
                            : "sk-or-v1-... or sk-... or nvapi-..."
                        }
                        className="w-full bg-background border border-border rounded-lg px-3 py-2 text-xs font-mono"
                      />
                    </div>
                  </div>
                </div>
              )}

              {mode === "anthropic" && (
                <div>
                  <label className="block text-xs font-medium text-muted-foreground mb-1">
                    Anthropic API Key {settings?.has_anthropic_key ? `(Saved: ${settings.anthropic_key_masked})` : ""}
                  </label>
                  <input
                    type="password"
                    value={anthropicKey}
                    onChange={(e) => setAnthropicKey(e.target.value)}
                    placeholder={
                      settings?.has_anthropic_key ? "Saved key active (paste to replace)" : "sk-ant-..."
                    }
                    className="w-full bg-background border border-border rounded-lg px-3 py-2 text-xs font-mono"
                  />
                </div>
              )}

              {mode === "ollama" && (
                <div>
                  <label className="block text-xs font-medium text-muted-foreground mb-1">
                    Ollama Server URL
                  </label>
                  <input
                    type="text"
                    value={ollamaUrl}
                    onChange={(e) => setOllamaUrl(e.target.value)}
                    className="w-full bg-background border border-border rounded-lg px-3 py-2 text-xs font-mono"
                  />
                </div>
              )}

              {mode === "lmstudio" && (
                <div>
                  <label className="block text-xs font-medium text-muted-foreground mb-1">
                    LM Studio URL
                  </label>
                  <input
                    type="text"
                    value={lmstudioUrl}
                    onChange={(e) => setLmstudioUrl(e.target.value)}
                    className="w-full bg-background border border-border rounded-lg px-3 py-2 text-xs font-mono"
                  />
                </div>
              )}

              {mode === "local" && (
                <div>
                  <label className="block text-xs font-medium text-muted-foreground mb-1">
                    Local OpenAI-Compatible Base URL
                  </label>
                  <input
                    type="text"
                    value={localUrl}
                    onChange={(e) => setLocalUrl(e.target.value)}
                    placeholder="http://127.0.0.1:8080/v1"
                    className="w-full bg-background border border-border rounded-lg px-3 py-2 text-xs font-mono"
                  />
                </div>
              )}

              {/* Unified Zero-Typing Model Dropdown + Live Fetch */}
              {mode !== "disabled" && (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <label className="block text-xs font-medium text-muted-foreground">
                      Select Model
                    </label>
                    <button
                      type="button"
                      onClick={handleFetchModels}
                      disabled={fetchingModels}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-primary hover:underline disabled:opacity-50"
                    >
                      {fetchingModels ? (
                        <Loader2 className="w-3 h-3 animate-spin" />
                      ) : (
                        <DownloadCloud className="w-3 h-3" />
                      )}
                      <span>Fetch Live Models</span>
                    </button>
                  </div>

                  {!customModelMode ? (
                    <select
                      value={currentModel}
                      onChange={(e) => {
                        if (e.target.value === CUSTOM_SENTINEL) {
                          setCustomModelMode(true);
                        } else {
                          setCurrentModel(e.target.value);
                        }
                      }}
                      className="w-full bg-background border border-border rounded-lg px-3 py-2 text-xs font-mono text-foreground focus:outline-none focus:ring-2 focus:ring-primary/30"
                    >
                      {modelOptions.map((m) => (
                        <option key={m} value={m}>
                          {m}
                        </option>
                      ))}
                      <option value={CUSTOM_SENTINEL}>+ Enter custom model ID...</option>
                    </select>
                  ) : (
                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={currentModel}
                        onChange={(e) => setCurrentModel(e.target.value)}
                        placeholder="Enter model ID..."
                        className="flex-1 bg-background border border-border rounded-lg px-3 py-2 text-xs font-mono"
                      />
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => setCustomModelMode(false)}
                        className="text-xs h-9"
                      >
                        List
                      </Button>
                    </div>
                  )}

                  {fetchHint && (
                    <p className="text-[11px] text-muted-foreground font-mono">{fetchHint}</p>
                  )}
                </div>
              )}

              {mode === "disabled" && (
                <div className="p-3 rounded-lg bg-secondary/50 border border-border text-xs text-muted-foreground">
                  Static-Only Mode runs AST parsing, Semgrep offline rules, Bandit, ESLint, and Radon
                  completely offline with zero LLM inference.
                </div>
              )}

              {/* Shared Tuning */}
              {mode !== "disabled" && (
                <div className="grid sm:grid-cols-2 gap-3 pt-2 border-t border-border">
                  <label className="flex items-center gap-2 text-xs text-foreground cursor-pointer">
                    <input
                      type="checkbox"
                      checked={jsonMode}
                      onChange={(e) => setJsonMode(e.target.checked)}
                      className="rounded border-border"
                    />
                    <span>Request strict JSON output (auto-fallbacks if unsupported)</span>
                  </label>
                  <div className="flex items-center justify-end gap-2">
                    <span className="text-xs text-muted-foreground">Max Tokens:</span>
                    <input
                      type="number"
                      min={512}
                      max={32768}
                      step={512}
                      value={maxTokens}
                      onChange={(e) => setMaxTokens(Number(e.target.value) || 4096)}
                      className="w-24 bg-background border border-border rounded-lg px-2.5 py-1 text-xs font-mono"
                    />
                  </div>
                </div>
              )}

              {/* Test Result Banner */}
              {testResult && (
                <div
                  className={`p-3 rounded-lg border text-xs flex items-start gap-2 ${
                    testResult.ok
                      ? "bg-[#1AA053]/10 border-[#1AA053]/30 text-[#1AA053] dark:text-emerald-400"
                      : "bg-destructive/10 border-destructive/30 text-destructive"
                  }`}
                >
                  {testResult.ok ? (
                    <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                  ) : (
                    <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  )}
                  <div className="min-w-0">
                    <div className="font-semibold">
                      {testResult.ok
                        ? `Connected to ${testResult.provider} (${testResult.model}) in ${testResult.latency_ms}ms`
                        : `Connection failed (${testResult.provider || "none"})`}
                    </div>
                    {testResult.reply_preview && (
                      <div className="font-mono text-[11px] opacity-85 truncate mt-0.5">
                        Reply: {testResult.reply_preview}
                      </div>
                    )}
                    {testResult.error && (
                      <div className="font-mono text-[11px] mt-0.5 break-all">{testResult.error}</div>
                    )}
                  </div>
                </div>
              )}

              {savedNotice && (
                <div className="p-2.5 rounded-lg bg-[#1AA053]/10 border border-[#1AA053]/30 text-[#1AA053] dark:text-emerald-400 text-xs flex items-center gap-2 font-medium">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>AI Engine settings saved and active immediately.</span>
                </div>
              )}
            </>
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3.5 border-t border-border bg-muted/15 flex items-center justify-between gap-2 shrink-0">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleTest}
            disabled={testing || loading}
            className="text-xs h-9 gap-1.5"
          >
            {testing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Zap className="w-3.5 h-3.5 text-primary" />}
            <span>Test Connection</span>
          </Button>

          <div className="flex items-center gap-2">
            <Button type="button" variant="outline" size="sm" onClick={onClose} className="text-xs h-9">
              Close
            </Button>
            <Button
              type="button"
              size="sm"
              onClick={handleSave}
              disabled={saving || loading}
              className="text-xs h-9 px-4 bg-[#3A57E8] hover:bg-[#344ED1] text-white shadow-hope-primary"
            >
              {saving ? "Saving..." : "Save & Apply"}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default AISettingsModal;
