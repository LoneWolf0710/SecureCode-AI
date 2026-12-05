import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  Code,
  Terminal,
  EyeOff,
  ArrowRight,
  Download,
  Wand2,
  FolderOpen,
  ShieldAlert,
  CheckCircle2,
  Loader2,
} from "lucide-react";
import { api } from "../api/client";
import {
  BatchRemediateResult,
  Finding,
  Patch,
  ScanEvent,
  Submission,
} from "../types";
import { Timeline } from "../components/Timeline";
import { DiffViewer } from "../components/DiffViewer";
import { CodeExplorer } from "../components/CodeExplorer";

interface SubmissionDetailProps {
  submissionId: string;
  onNavigateToAssessment: () => void;
}

export const SubmissionDetail: React.FC<SubmissionDetailProps> = ({
  submissionId,
  onNavigateToAssessment,
}) => {
  const [submission, setSubmission] = useState<Submission | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [selectedPatch, setSelectedPatch] = useState<Patch | null>(null);
  const [, setPatches] = useState<Patch[]>([]);
  const [events, setEvents] = useState<ScanEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [workspaceTab, setWorkspaceTab] = useState<"findings" | "explorer">("findings");
  const [batchFixing, setBatchFixing] = useState(false);
  const [batchResult, setBatchResult] = useState<BatchRemediateResult | null>(null);
  const [patchNotice, setPatchNotice] = useState<{ file: string; score: number | null } | null>(null);

  // Filter states
  const [filterSeverity, setFilterSeverity] = useState<string>("");
  const [filterSource, setFilterSource] = useState<string>("");
  const [filterConfidence, setFilterConfidence] = useState<string>("");

  // Dismissal modal
  const [isDismissModalOpen, setIsDismissModalOpen] = useState(false);
  const [dismissNote, setDismissNote] = useState("");
  const [dismissing, setDismissing] = useState(false);
  const [dismissError, setDismissError] = useState<string | null>(null);

  const loadData = async () => {
    try {
      setLoading(true);
      setError(null);
      const sub = await api.submissions.get(submissionId);
      setSubmission(sub);
      if (sub.events) setEvents(sub.events);

      const fList = await api.findings.list(submissionId);
      setFindings(fList);
      if (fList.length > 0 && !selectedFinding) {
        setSelectedFinding(fList[0]);
      }
    } catch (err: any) {
      setError(err.message || "Failed to load submission details");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();

    const disconnect = api.submissions.connectEvents(submissionId, {
      onStage: (event) => {
        setEvents((prev) => {
          if (prev.some((e) => e.id === event.id)) return prev;
          return [...prev, event];
        });
        setSubmission((prev) => (prev ? { ...prev, stage: event.stage } : prev));
      },
      onComplete: (status) => {
        setSubmission((prev) =>
          prev ? { ...prev, status: status as any, stage: "completed" } : prev
        );
        Promise.all([
          api.submissions.get(submissionId),
          api.findings.list(submissionId),
        ]).then(([updatedSub, updatedFindings]) => {
          setSubmission(updatedSub);
          setFindings(updatedFindings);
          if (updatedFindings.length > 0 && !selectedFinding) {
            setSelectedFinding(updatedFindings[0]);
          }
        });
      },
    });

    return () => disconnect();
  }, [submissionId]);

  useEffect(() => {
    if (!selectedFinding) {
      setSelectedPatch(null);
      return;
    }
    api.findings.getPatches(selectedFinding.id).then((pList) => {
      setPatches(pList);
      setSelectedPatch(pList[0] || null);
    });
  }, [selectedFinding]);

  const handleDismiss = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFinding) return;
    if (!dismissNote.trim()) {
      setDismissError(
        "A justification note is required to dismiss a finding (FR-11 audit log)"
      );
      return;
    }

    try {
      setDismissing(true);
      setDismissError(null);
      const updated = await api.findings.dismiss(selectedFinding.id, dismissNote);
      setFindings((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
      setSelectedFinding(updated);
      setIsDismissModalOpen(false);
      setDismissNote("");
    } catch (err: any) {
      setDismissError(err.message || "Failed to dismiss finding");
    } finally {
      setDismissing(false);
    }
  };

  const handleFixAllSafe = async () => {
    try {
      setBatchFixing(true);
      setBatchResult(null);
      const res = await api.submissions.remediateAll(submissionId, true);
      setBatchResult(res);
      setSelectedFinding(null);
      await loadData();
    } catch (err: any) {
      alert(err.message || "Batch remediation failed");
    } finally {
      setBatchFixing(false);
    }
  };

  const handleExportZip = async () => {
    try {
      const blob = await api.submissions.exportZip(submissionId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `securecode-${submissionId.slice(0, 8)}.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err: any) {
      alert(err.message || "Failed to export archive");
    }
  };

  const filteredFindings = findings.filter((f) => {
    if (filterSeverity && f.severity !== filterSeverity) return false;
    if (filterSource && f.source !== filterSource) return false;
    if (filterConfidence && f.confidence !== filterConfidence) return false;
    return true;
  });

  if (loading && !submission) {
    return (
      <div className="max-w-7xl mx-auto px-6 py-20 text-center">
        <div className="w-8 h-8 border-2 border-primary border-t-transparent rounded-full animate-spin mx-auto mb-3" />
        <div className="text-xs font-mono text-muted-foreground">
          Loading Hope UI audit workspace...
        </div>
      </div>
    );
  }

  if (error || !submission) {
    return (
      <div className="max-w-7xl mx-auto px-6 py-16 text-center text-destructive">
        <AlertTriangle className="w-8 h-8 mx-auto mb-2 opacity-80" />
        <div className="text-base font-semibold">{error || "Submission not found"}</div>
      </div>
    );
  }

  const activeCount = findings.filter((f) => !f.dismissed).length;
  const artifacts = submission.artifacts || [];

  return (
    <div className="max-w-7xl mx-auto space-y-6">
      {/* Real-time Pipeline Timeline */}
      <Timeline submission={submission} events={events} />

      {/* Workspace Tabs & Batch Controls Bar */}
      <div className="hope-card p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1.5 bg-muted/50 dark:bg-secondary p-1 rounded-lg border border-border">
          <button
            type="button"
            onClick={() => setWorkspaceTab("findings")}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition-all ${
              workspaceTab === "findings"
                ? "bg-[#3A57E8] text-white shadow-sm"
                : "text-muted-foreground hover:text-foreground"
            }`}
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            <span>Findings &amp; Patches ({activeCount})</span>
          </button>
          <button
            type="button"
            onClick={() => setWorkspaceTab("explorer")}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition-all ${
              workspaceTab === "explorer"
                ? "bg-[#3A57E8] text-white shadow-sm"
                : "text-muted-foreground hover:text-foreground"
            }`}
          >
            <FolderOpen className="w-3.5 h-3.5" />
            <span>Code Explorer ({artifacts.length})</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {activeCount > 0 && (
            <button
              type="button"
              onClick={handleFixAllSafe}
              disabled={batchFixing}
              className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-[#1AA053] hover:bg-[#15803d] text-white shadow-sm transition-all flex items-center gap-1.5 disabled:opacity-60"
            >
              {batchFixing ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Patching Workspace...</span>
                </>
              ) : (
                <>
                  <Wand2 className="w-3.5 h-3.5" />
                  <span>Fix All Safe Issues ({activeCount})</span>
                </>
              )}
            </button>
          )}
          <button
            type="button"
            onClick={handleExportZip}
            className="px-3 py-2 rounded-lg text-xs font-medium bg-card border border-border text-foreground hover:bg-secondary hover:text-primary transition-colors flex items-center gap-1.5"
            title="Download current workspace artifacts as ZIP"
          >
            <Download className="w-3.5 h-3.5 text-primary" />
            <span>Export ZIP</span>
          </button>
          <button
            type="button"
            onClick={onNavigateToAssessment}
            className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-[#3A57E8] hover:bg-[#344ED1] text-white shadow-hope-primary transition-colors flex items-center gap-1.5"
          >
            <span>5D Scorecard</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Single Patch Applied Confirmation Banner */}
      {patchNotice && (
        <div className="hope-card p-4 bg-[#1AA053]/10 border-[#1AA053]/30 flex flex-wrap items-center justify-between gap-4 text-xs">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-[#1AA053]/20 text-[#1AA053]">
              <CheckCircle2 className="w-5 h-5" />
            </div>
            <div>
              <div className="font-bold text-foreground">
                Patch Applied &amp; Re-Audited: <span className="font-mono">{patchNotice.file}</span>
              </div>
              <div className="text-muted-foreground mt-0.5 font-mono">
                {patchNotice.score !== null
                  ? `Updated 5D Composite Score: ${patchNotice.score.toFixed(1)} / 100`
                  : "Findings and 5D Scorecard have been refreshed."}
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setPatchNotice(null)}
            className="text-xs text-muted-foreground hover:text-foreground font-medium"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Batch Remediation Summary Banner */}
      {batchResult && (
        <div className="hope-card p-4 bg-[#1AA053]/10 border-[#1AA053]/30 flex flex-wrap items-center justify-between gap-4 text-xs">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-[#1AA053]/20 text-[#1AA053]">
              <CheckCircle2 className="w-5 h-5" />
            </div>
            <div>
              <div className="font-bold text-foreground">
                Batch AST Remediation Complete: {batchResult.patched_count} / {batchResult.total_findings} fixed
              </div>
              <div className="text-muted-foreground mt-0.5 font-mono">
                Modified files: {batchResult.files_modified.join(", ") || "None"}
                {batchResult.skipped_count > 0 && ` · ${batchResult.skipped_count} require manual review`}
              </div>
            </div>
          </div>

          {typeof batchResult.score_before === "number" && typeof batchResult.score_after === "number" && (
            <div className="flex items-center gap-2 font-mono font-bold bg-card px-3.5 py-2 rounded-lg border border-border">
              <span className="text-muted-foreground">{batchResult.score_before.toFixed(1)}</span>
              <ArrowRight className="w-3.5 h-3.5 text-primary" />
              <span className="text-[#1AA053] dark:text-emerald-400 text-sm">
                {batchResult.score_after.toFixed(1)} / 100
              </span>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: INTERACTIVE MULTI-FILE CODE EXPLORER */}
      {workspaceTab === "explorer" && (
        <CodeExplorer
          artifacts={artifacts}
          findings={findings}
          selectedFinding={selectedFinding}
          onSelectFinding={(f) => {
            setSelectedFinding(f);
            setWorkspaceTab("findings");
          }}
        />
      )}

      {/* TAB 1: FINDINGS RAIL + DIFF INSPECTOR */}
      {workspaceTab === "findings" && (
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left Column: Findings List Rail (5 cols) */}
        <div className="lg:col-span-5 hope-card overflow-hidden">
          <div className="p-4 bg-muted/30 border-b border-border flex items-center justify-between">
            <div>
              <h3 className="font-display font-bold text-base text-foreground">
                Vulnerability Findings
              </h3>
              <div className="text-xs text-muted-foreground mt-0.5">
                {findings.length} detected ({activeCount} active)
              </div>
            </div>
            {artifacts.length > 0 && (
              <button
                type="button"
                onClick={() => setWorkspaceTab("explorer")}
                className="text-xs font-semibold text-primary hover:underline flex items-center gap-1"
              >
                <FolderOpen className="w-3.5 h-3.5" />
                <span>Browse Source</span>
              </button>
            )}
          </div>

          {/* Filter Bar */}
          <div className="p-3 bg-muted/15 border-b border-border flex flex-wrap gap-2 text-xs">
            <select
              value={filterSeverity}
              onChange={(e) => setFilterSeverity(e.target.value)}
              className="bg-background border border-border rounded-lg px-2.5 py-1.5 text-[11px] font-medium text-foreground focus:outline-none focus:ring-2 focus:ring-primary/30"
            >
              <option value="">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>

            <select
              value={filterSource}
              onChange={(e) => setFilterSource(e.target.value)}
              className="bg-background border border-border rounded-lg px-2.5 py-1.5 text-[11px] font-medium text-foreground focus:outline-none focus:ring-2 focus:ring-primary/30"
            >
              <option value="">All Sources</option>
              <option value="both">Both (SAST ∥ AI)</option>
              <option value="ai">AI Only</option>
              <option value="static">Static Only</option>
            </select>

            <select
              value={filterConfidence}
              onChange={(e) => setFilterConfidence(e.target.value)}
              className="bg-background border border-border rounded-lg px-2.5 py-1.5 text-[11px] font-medium text-foreground focus:outline-none focus:ring-2 focus:ring-primary/30"
            >
              <option value="">All Confidences</option>
              <option value="high">High</option>
              <option value="verified">Verified in Sandbox</option>
              <option value="pending_proof">Pending Proof</option>
            </select>
          </div>

          {/* Findings List Items */}
          <div className="divide-y divide-border max-h-[700px] overflow-y-auto">
            {filteredFindings.length === 0 ? (
              <div className="p-8 text-center text-muted-foreground text-xs">
                No findings match the current filter criteria.
              </div>
            ) : (
              filteredFindings.map((f) => {
                const isSelected = selectedFinding?.id === f.id;
                const isCriticalOrHigh = f.severity === "CRITICAL" || f.severity === "HIGH";

                return (
                  <div
                    key={f.id}
                    onClick={() => setSelectedFinding(f)}
                    className={`p-4 transition-all duration-150 cursor-pointer text-left relative ${
                      isSelected
                        ? "bg-secondary/80 border-l-4 border-l-[#3A57E8]"
                        : "hover:bg-muted/30"
                    } ${f.dismissed ? "opacity-55" : ""}`}
                  >
                    <div className="flex items-start justify-between gap-2 mb-2">
                      <div className="flex items-center gap-2">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                            isCriticalOrHigh
                              ? "bg-[#C03221]/15 text-[#C03221] dark:text-[#FC5A5A]"
                              : "bg-[#F16A1B]/15 text-[#F16A1B]"
                          }`}
                        >
                          {f.severity}
                        </span>
                        <span className="font-mono text-xs text-foreground font-bold">
                          {f.cwe_id}
                        </span>
                      </div>

                      {f.source === "both" ? (
                        <span className="text-[10px] font-semibold px-2.5 py-0.5 rounded-full bg-[#1AA053]/15 text-[#1AA053] dark:text-emerald-400">
                          SAST ∥ AI Match
                        </span>
                      ) : f.source === "ai" ? (
                        <span className="text-[10px] font-semibold px-2.5 py-0.5 rounded-full bg-[#3A57E8]/15 text-primary">
                          AI Reasoning
                        </span>
                      ) : (
                        <span className="text-[10px] font-medium px-2.5 py-0.5 rounded-full bg-muted text-muted-foreground">
                          Static ({f.tool})
                        </span>
                      )}
                    </div>

                    <h4 className="text-xs font-semibold text-foreground line-clamp-1 mb-1.5">
                      {f.title}
                    </h4>

                    <div className="flex items-center justify-between text-[11px] text-muted-foreground font-mono">
                      <span>
                        {f.file_path}:{f.line_start}
                      </span>
                      {f.dismissed ? (
                        <span className="italic">Dismissed (FP)</span>
                      ) : (
                        <span className="text-primary font-sans font-semibold text-[11px]">
                          Inspect &rarr;
                        </span>
                      )}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Right Column: Evidence Chain, Docker Terminal Logs & Diff Review (7 cols) */}
        <div className="lg:col-span-7 space-y-6">
          {selectedFinding ? (
            <>
              {/* Finding Overview Card */}
              <div className="hope-card p-6">
                <div className="flex flex-wrap items-start justify-between gap-4 mb-4">
                  <div>
                    <div className="flex items-center gap-2 mb-2">
                      <span className="text-xs font-mono px-2.5 py-0.5 rounded-md bg-secondary text-primary font-bold">
                        {selectedFinding.cwe_id}
                      </span>
                      <span className="text-xs font-mono text-muted-foreground">
                        OWASP:{" "}
                        <span className="text-foreground font-medium">
                          {selectedFinding.owasp_category || "Uncategorized"}
                        </span>
                      </span>
                    </div>
                    <h3 className="font-display text-xl font-bold text-foreground leading-tight">
                      {selectedFinding.title}
                    </h3>
                  </div>

                  <div>
                    {!selectedFinding.dismissed ? (
                      <button
                        type="button"
                        onClick={() => setIsDismissModalOpen(true)}
                        className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium text-muted-foreground hover:text-foreground bg-background hover:bg-muted/50 border border-border transition-colors"
                        title="Mark as false positive (FR-11)"
                      >
                        <EyeOff className="w-3.5 h-3.5" />
                        <span>Dismiss FP</span>
                      </button>
                    ) : (
                      <span className="text-xs font-mono text-muted-foreground italic bg-muted px-3 py-1.5 rounded-lg">
                        Dismissed as False Positive
                      </span>
                    )}
                  </div>
                </div>

                {selectedFinding.dismissed_note && (
                  <div className="mb-4 p-3.5 rounded-lg bg-muted/40 border border-border text-xs text-foreground font-mono">
                    <span className="text-[#F16A1B] font-semibold">Audit Justification: </span>
                    {selectedFinding.dismissed_note}
                  </div>
                )}

              {/* Technical Location Bar */}
              <div className="bg-background border border-border rounded-lg p-3.5 text-xs font-mono mb-5 grid grid-cols-2 sm:grid-cols-3 gap-3 items-center">
                <div>
                  <span className="text-muted-foreground block text-[10px] uppercase">
                    File Path
                  </span>
                  <button
                    type="button"
                    onClick={() => setWorkspaceTab("explorer")}
                    className="text-primary hover:underline font-semibold text-left"
                    title="View in Code Explorer"
                  >
                    {selectedFinding.file_path}
                  </button>
                </div>
                  <div>
                    <span className="text-muted-foreground block text-[10px] uppercase">
                      Line Range
                    </span>
                    <span className="text-primary font-semibold">
                      Lines {selectedFinding.line_start} &mdash; {selectedFinding.line_end}
                    </span>
                  </div>
                  <div>
                    <span className="text-muted-foreground block text-[10px] uppercase">
                      Enclosing Scope
                    </span>
                    <span className="text-foreground truncate block">
                      {selectedFinding.enclosing_symbol || "(top-level module)"}
                    </span>
                  </div>
                </div>

                {/* Explanation & Exploit Hypothesis */}
                <div className="space-y-3.5 text-xs text-muted-foreground leading-relaxed">
                  <div>
                    <h5 className="font-semibold text-foreground mb-1 text-sm">
                      Vulnerability Mechanics
                    </h5>
                    <p className="leading-relaxed text-foreground/90">
                      {selectedFinding.explanation}
                    </p>
                  </div>

                  {selectedFinding.exploit_hypothesis && (
                    <div className="p-3.5 rounded-lg bg-[#C03221]/[0.06] dark:bg-[#FC5A5A]/[0.08] border border-[#C03221]/25 text-foreground">
                      <h5 className="font-bold text-[#C03221] dark:text-[#FC5A5A] mb-1 flex items-center gap-1.5 text-xs">
                        <AlertTriangle className="w-3.5 h-3.5" />
                        <span>Dynamic Exploit Hypothesis</span>
                      </h5>
                      <p className="leading-relaxed text-xs">
                        {selectedFinding.exploit_hypothesis}
                      </p>
                    </div>
                  )}
                </div>

                {/* Sandbox Micro-Container Evidence Console */}
                {selectedFinding.sandbox_runs && selectedFinding.sandbox_runs.length > 0 && (
                  <div className="mt-6 pt-5 border-t border-border">
                    <div className="flex items-center justify-between mb-2.5">
                      <h5 className="font-semibold text-xs text-foreground flex items-center gap-2">
                        <Terminal className="w-4 h-4 text-primary" />
                        <span>Docker Sandbox Execution Proof</span>
                      </h5>
                      <span className="text-[10px] font-mono text-[#1AA053] dark:text-emerald-400 bg-[#1AA053]/15 px-2.5 py-0.5 rounded-full font-bold">
                        {selectedFinding.sandbox_runs[0].verdict}
                      </span>
                    </div>

                    <div className="bg-[#111113] rounded-lg p-4 font-mono text-[11px] text-zinc-200 border border-border space-y-2">
                      <div className="text-zinc-400 flex justify-between text-[10px] border-b border-zinc-700/70 pb-1.5">
                        <span>Container: --network none &middot; 512MB RAM &middot; non-root</span>
                        <span>Execution: {selectedFinding.sandbox_runs[0].duration_ms}ms</span>
                      </div>
                      {selectedFinding.sandbox_runs[0].stdout_logs && (
                        <pre className="overflow-x-auto text-emerald-400 whitespace-pre-wrap">
                          {selectedFinding.sandbox_runs[0].stdout_logs}
                        </pre>
                      )}
                      {selectedFinding.sandbox_runs[0].stderr_logs && (
                        <pre className="overflow-x-auto text-[#FC5A5A] whitespace-pre-wrap">
                          {selectedFinding.sandbox_runs[0].stderr_logs}
                        </pre>
                      )}
                      {selectedFinding.sandbox_runs[0].error_message && (
                        <pre className="overflow-x-auto text-amber-300 whitespace-pre-wrap">
                          {selectedFinding.sandbox_runs[0].error_message}
                        </pre>
                      )}
                    </div>
                  </div>
                )}
              </div>

              {/* Interactive Split Diff Viewer */}
              <DiffViewer
                finding={selectedFinding}
                patch={selectedPatch}
                onPatchGenerated={(newPatch) => {
                  setSelectedPatch(newPatch);
                  setPatches((prev) => [newPatch, ...prev]);
                }}
                onPatchApplied={(res) => {
                  setPatchNotice({
                    file: selectedFinding.file_path,
                    score: typeof res?.composite_score === "number" ? res.composite_score : null,
                  });
                  setSelectedFinding(null);
                  loadData();
                }}
              />
            </>
          ) : (
            <div className="hope-card p-16 text-center text-muted-foreground">
              <div className="w-12 h-12 rounded-xl bg-secondary text-primary flex items-center justify-center mx-auto mb-3">
                <Code className="w-6 h-6" />
              </div>
              <div className="text-base font-semibold text-foreground">Select a Finding</div>
              <p className="text-xs text-muted-foreground mt-1 max-w-sm mx-auto">
                Choose any detected vulnerability on the left rail to view its evidence trail and
                generate an autonomous search-and-replace patch.
              </p>
            </div>
          )}
        </div>
      </div>
      )}

      {/* Dismissal Modal (FR-11) */}
      {isDismissModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm">
          <div className="hope-card max-w-md w-full p-6 shadow-2xl">
            <h3 className="font-display font-bold text-base text-foreground mb-1.5">
              Dismiss Finding as False Positive
            </h3>
            <p className="text-xs text-muted-foreground mb-4 leading-relaxed">
              In accordance with enterprise compliance standard (FR-11), all false-positive
              dismissals require an auditable justification note.
            </p>

            {dismissError && (
              <div className="mb-4 p-3 rounded-lg bg-destructive/10 border border-destructive/25 text-destructive text-xs">
                {dismissError}
              </div>
            )}

            <form onSubmit={handleDismiss} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-foreground mb-1.5">
                  Auditable Justification Note *
                </label>
                <textarea
                  rows={4}
                  required
                  value={dismissNote}
                  onChange={(e) => setDismissNote(e.target.value)}
                  placeholder="e.g. Input is strictly sanitized upstream by api_gateway.py..."
                  className="w-full bg-background border border-border rounded-lg p-3 text-xs text-foreground focus:outline-none focus:ring-2 focus:ring-primary/30 resize-none font-mono"
                />
              </div>

              <div className="flex items-center justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setIsDismissModalOpen(false)}
                  className="px-4 py-2 text-xs text-muted-foreground hover:text-foreground rounded-lg hover:bg-muted/50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={dismissing}
                  className="px-4 py-2 text-xs font-semibold rounded-lg bg-[#3A57E8] hover:bg-[#344ED1] text-white shadow-hope-primary disabled:opacity-50"
                >
                  {dismissing ? "Recording Decision..." : "Confirm & Dismiss Finding"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
