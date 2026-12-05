import React from "react";
import { CheckCircle2, Circle, AlertCircle, Loader2, Cpu, Terminal } from "lucide-react";
import { ScanEvent, Submission } from "../types";

interface TimelineProps {
  submission: Submission;
  events?: ScanEvent[];
}

const ORDERED_STAGES = [
  { key: "queued", label: "Queued", desc: "Workspace initialized" },
  { key: "analyzing", label: "Static Cross-Check", desc: "Bandit & Semgrep parallel scan" },
  { key: "static_complete", label: "Taxonomy Mapping", desc: "Normalized to CWE standard" },
  { key: "ai_complete", label: "AI Reasoning", desc: "Corroboration & fuzzy merge" },
  { key: "verifying", label: "Sandbox Proof", desc: "Isolated Docker harness" },
  { key: "completed", label: "Verified & Scored", desc: "AST patch & scorecard ready" },
];

export const Timeline: React.FC<TimelineProps> = ({ submission, events = [] }) => {
  const currentStage = submission.stage;
  const isFailed = submission.status === "failed";
  const isCompleted = submission.status === "completed";

  const stageKeys = ORDERED_STAGES.map((s) => s.key);
  let activeIndex = stageKeys.indexOf(currentStage);
  if (activeIndex === -1) {
    if (isCompleted) activeIndex = stageKeys.length - 1;
    else if (currentStage.includes("sandbox")) activeIndex = 4;
    else activeIndex = 1;
  }

  return (
    <div className="hope-card p-6 mb-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 mb-5">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-secondary flex items-center justify-center text-primary shrink-0">
            <Cpu className="w-5 h-5" />
          </div>
          <div>
            <h3 className="font-display font-bold text-base text-foreground flex flex-wrap items-center gap-2">
              <span>Pipeline Stage Progression</span>
              {submission.status === "analyzing" && (
                <span className="inline-flex items-center gap-1.5 text-[11px] text-primary bg-secondary px-2.5 py-0.5 rounded-full font-semibold">
                  <Loader2 className="w-3 h-3 animate-spin" />
                  LIVE STREAMING
                </span>
              )}
              {isCompleted && (
                <span className="inline-flex items-center gap-1.5 text-[11px] text-[#1AA053] dark:text-emerald-400 bg-[#1AA053]/15 px-2.5 py-0.5 rounded-full font-semibold">
                  <CheckCircle2 className="w-3 h-3" />
                  SCAN COMPLETED
                </span>
              )}
              {isFailed && (
                <span className="inline-flex items-center gap-1.5 text-[11px] text-[#C03221] dark:text-[#FC5A5A] bg-[#C03221]/15 px-2.5 py-0.5 rounded-full font-semibold">
                  <AlertCircle className="w-3 h-3" />
                  FAILED
                </span>
              )}
            </h3>
            <div className="text-xs font-mono text-muted-foreground mt-0.5">
              Audit ID: <span className="text-foreground font-semibold">{submission.id}</span> &middot; Language:{" "}
              <span className="text-primary font-semibold uppercase">{submission.language}</span>
            </div>
          </div>
        </div>

        <div className="text-xs font-medium text-muted-foreground bg-muted/50 px-3 py-1.5 rounded-lg border border-border">
          Source: <span className="text-foreground font-semibold capitalize">{submission.source_type}</span>
        </div>
      </div>

      {/* Stepper Grid */}
      <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-3">
        {ORDERED_STAGES.map((stage, idx) => {
          const isDone = isCompleted || idx < activeIndex;
          const isCurrent = !isCompleted && !isFailed && idx === activeIndex;

          return (
            <div
              key={stage.key}
              className={`p-3.5 rounded-lg border text-left transition-all ${
                isDone
                  ? "bg-[#1AA053]/[0.06] border-[#1AA053]/30 text-foreground"
                  : isCurrent
                  ? "bg-secondary border-primary text-foreground shadow-sm"
                  : "bg-background/60 border-border text-muted-foreground"
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <span className="text-[11px] font-mono font-semibold text-muted-foreground">
                  0{idx + 1}
                </span>
                {isDone ? (
                  <CheckCircle2 className="w-4 h-4 text-[#1AA053]" />
                ) : isCurrent ? (
                  <Loader2 className="w-4 h-4 text-primary animate-spin" />
                ) : (
                  <Circle className="w-4 h-4 text-muted-foreground/40" />
                )}
              </div>
              <div className="text-xs font-bold leading-snug">{stage.label}</div>
              <div className="text-[11px] text-muted-foreground mt-1 leading-tight line-clamp-1">
                {stage.desc}
              </div>
            </div>
          );
        })}
      </div>

      {/* SSE Live Log Console Stream */}
      {events.length > 0 && (
        <div className="mt-5 pt-4 border-t border-border">
          <div className="text-[11px] font-mono uppercase tracking-wider text-muted-foreground mb-2 flex items-center justify-between">
            <div className="flex items-center gap-1.5 font-semibold">
              <Terminal className="w-3.5 h-3.5 text-primary" />
              <span>Real-Time SSE Event Stream</span>
            </div>
            <span>{events.length} events logged</span>
          </div>

          <div className="bg-[#111113] text-zinc-200 rounded-lg p-3.5 max-h-36 overflow-y-auto font-mono text-xs space-y-2 border border-border">
            {events.map((ev, i) => (
              <div key={ev.id || i} className="flex items-start gap-2.5">
                <span className="text-zinc-400 text-[10px] pt-0.5 whitespace-nowrap">
                  {new Date(ev.created_at).toLocaleTimeString()}
                </span>
                <span className="px-2 py-0.5 rounded text-[10px] bg-zinc-800 text-zinc-100 border border-zinc-700 font-semibold whitespace-nowrap">
                  {ev.stage}
                </span>
                <span className="text-zinc-200 break-words flex-1 text-[11px] leading-relaxed">
                  {ev.message}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
