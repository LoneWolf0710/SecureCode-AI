import React, { useState } from "react";
import {
  Check,
  Copy,
  ShieldCheck,
  AlertTriangle,
  Sparkles,
  Terminal,
  Wand2,
  CheckCircle2,
  Loader2,
} from "lucide-react";
import { Finding, Patch } from "../types";
import { api } from "../api/client";

interface DiffViewerProps {
  finding: Finding;
  patch: Patch | null;
  onPatchGenerated?: (newPatch: Patch) => void;
  onPatchApplied?: (result: { applied: boolean; composite_score: number | null }) => void;
}

export const DiffViewer: React.FC<DiffViewerProps> = ({
  finding,
  patch,
  onPatchGenerated,
  onPatchApplied,
}) => {
  const [generating, setGenerating] = useState(false);
  const [applying, setApplying] = useState(false);
  const [appliedInfo, setAppliedInfo] = useState<{ score: number | null } | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleGenerate = async () => {
    try {
      setGenerating(true);
      setError(null);
      setAppliedInfo(null);
      const res = await api.findings.remediate(finding.id);
      onPatchGenerated?.(res);
    } catch (err: any) {
      setError(err.message || "Failed to generate remediation patch");
    } finally {
      setGenerating(false);
    }
  };

  const handleApply = async () => {
    if (!patch) return;
    try {
      setApplying(true);
      setError(null);
      const res = await api.findings.applyPatch(finding.id, patch.id);
      setAppliedInfo({ score: res.composite_score });
      onPatchApplied?.(res);
    } catch (err: any) {
      setError(err.message || "Failed to apply remediation patch");
    } finally {
      setApplying(false);
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const sandboxSkipped =
    patch?.status === "failed" &&
    Boolean(patch.error_message?.toLowerCase().includes("sandbox unavailable"));

  return (
    <div className="hope-card overflow-hidden">
      {/* Top Header */}
      <div className="px-6 py-4 bg-muted/30 border-b border-border flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-[#1AA053]/15 flex items-center justify-center text-[#1AA053]">
            <Sparkles className="w-4 h-4" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h4 className="font-display font-bold text-sm text-foreground">
                Autonomous Remediation Patch
              </h4>
              {patch?.status === "verified" && (
                <span className="inline-flex items-center gap-1 text-[10px] font-mono font-bold text-[#1AA053] dark:text-emerald-400 bg-[#1AA053]/15 px-2.5 py-0.5 rounded-full">
                  <ShieldCheck className="w-3 h-3" />
                  PATCH_VERIFIED IN DOCKER
                </span>
              )}
              {sandboxSkipped && (
                <span className="inline-flex items-center gap-1 text-[10px] font-mono font-semibold text-[#F16A1B] bg-[#F16A1B]/15 px-2.5 py-0.5 rounded-full">
                  Sandbox Skipped (Docker Offline)
                </span>
              )}
              {patch?.ast_valid && (
                <span className="text-[10px] font-mono font-semibold text-primary bg-secondary px-2.5 py-0.5 rounded-full">
                  AST Validated
                </span>
              )}
            </div>
            <div className="text-xs text-muted-foreground mt-0.5">
              Deterministic search-and-replace block substitution
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!patch ? (
            <button
              type="button"
              onClick={handleGenerate}
              disabled={generating}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-[#3A57E8] hover:bg-[#344ED1] text-white font-semibold text-xs shadow-hope-primary transition-all disabled:opacity-50 active:scale-95"
            >
              {generating ? (
                <>
                  <div className="w-3.5 h-3.5 border-2 border-white border-t-transparent rounded-full animate-spin" />
                  <span>Synthesizing AST Patch...</span>
                </>
              ) : (
                <>
                  <Wand2 className="w-3.5 h-3.5" />
                  <span>Generate Verified Patch</span>
                </>
              )}
            </button>
          ) : (
            <>
              <button
                type="button"
                onClick={() => copyToClipboard(patch.replace_block)}
                className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-card border border-border text-xs font-medium text-foreground hover:bg-secondary hover:text-primary transition-colors"
              >
                {copied ? (
                  <Check className="w-3.5 h-3.5 text-[#1AA053]" />
                ) : (
                  <Copy className="w-3.5 h-3.5 text-primary" />
                )}
                <span>{copied ? "Copied!" : "Copy Code"}</span>
              </button>

              {patch.ast_valid && (
                <button
                  type="button"
                  onClick={handleApply}
                  disabled={applying || Boolean(appliedInfo)}
                  className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#1AA053] hover:bg-[#15803d] text-white text-xs font-semibold shadow-sm transition-colors disabled:opacity-60"
                >
                  {applying ? (
                    <>
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      <span>Applying &amp; Re-Auditing...</span>
                    </>
                  ) : appliedInfo ? (
                    <>
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>Applied to Workspace</span>
                    </>
                  ) : (
                    <>
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>Apply Patch &amp; Re-Score</span>
                    </>
                  )}
                </button>
              )}
            </>
          )}
        </div>
      </div>

      {error && (
        <div className="p-3.5 bg-destructive/10 border-b border-destructive/20 text-destructive text-xs flex items-center gap-2 font-mono">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {appliedInfo && (
        <div className="p-3.5 bg-[#1AA053]/10 border-b border-[#1AA053]/25 text-[#1AA053] dark:text-emerald-400 text-xs flex items-center justify-between font-medium">
          <span className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4" />
            Patch persisted into workspace artifact and submission re-audited.
          </span>
          {typeof appliedInfo.score === "number" && (
            <span className="font-mono font-bold">
              Updated Composite Score: {appliedInfo.score.toFixed(1)} / 100
            </span>
          )}
        </div>
      )}

      {/* Explanation Banner */}
      {patch?.explanation && (
        <div className="p-4 bg-muted/20 border-b border-border text-xs text-foreground flex items-start gap-3">
          <div className="p-1.5 rounded-lg bg-[#1AA053]/15 text-[#1AA053] mt-0.5 shrink-0">
            <ShieldCheck className="w-4 h-4" />
          </div>
          <div>
            <div className="font-semibold text-foreground mb-0.5">Neutralization Rationale:</div>
            <p className="leading-relaxed text-muted-foreground">{patch.explanation}</p>
          </div>
        </div>
      )}

      {/* Split-Diff Comparison Content */}
      {patch ? (
        <div className="grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:divide-x divide-border font-mono text-xs">
          {/* Left: Original Code */}
          <div className="p-5 bg-[#C03221]/[0.03] dark:bg-[#FC5A5A]/[0.04]">
            <div className="flex items-center justify-between text-[11px] font-bold text-[#C03221] dark:text-[#FC5A5A] uppercase tracking-wider mb-2.5">
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#C03221] dark:bg-[#FC5A5A]" />
                Original Vulnerable Block
              </span>
              <span className="text-[10px] bg-[#C03221]/10 px-2 py-0.5 rounded font-semibold">
                VERBATIM MATCH
              </span>
            </div>
            <pre className="p-4 rounded-lg bg-[#111113] border border-[#C03221]/30 text-rose-200 overflow-x-auto whitespace-pre-wrap leading-relaxed">
              <code>{patch.search_block}</code>
            </pre>
          </div>

          {/* Right: Remediation */}
          <div className="p-5 bg-[#1AA053]/[0.03] dark:bg-[#1AA053]/[0.05]">
            <div className="flex items-center justify-between text-[11px] font-bold text-[#1AA053] dark:text-emerald-400 uppercase tracking-wider mb-2.5">
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#1AA053]" />
                Remediated Replacement Block
              </span>
              <span className="text-[10px] bg-[#1AA053]/15 px-2 py-0.5 rounded font-semibold">
                AST VALIDATED
              </span>
            </div>
            <pre className="p-4 rounded-lg bg-[#111113] border border-[#1AA053]/30 text-emerald-200 overflow-x-auto whitespace-pre-wrap leading-relaxed">
              <code>{patch.replace_block}</code>
            </pre>
          </div>
        </div>
      ) : (
        <div className="p-12 text-center text-muted-foreground">
          <div className="w-12 h-12 rounded-xl bg-secondary text-primary flex items-center justify-center mx-auto mb-3">
            <Terminal className="w-6 h-6" />
          </div>
          <div className="text-sm font-semibold text-foreground">
            No patch generated for this flaw yet
          </div>
          <p className="text-xs text-muted-foreground mt-1 max-w-sm mx-auto leading-relaxed">
            Click &ldquo;Generate Verified Patch&rdquo; to synthesize a search-and-replace fix and
            validate syntax with language AST compilers.
          </p>
        </div>
      )}
    </div>
  );
};
