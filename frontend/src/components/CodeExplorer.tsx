import React, { useMemo, useState, useEffect } from "react";
import {
  FileCode2,
  FolderOpen,
  ShieldAlert,
  CheckCircle2,
  Braces,
  ArrowUpRight,
} from "lucide-react";
import { ArtifactDetail, Finding } from "../types";

interface CodeExplorerProps {
  artifacts: ArtifactDetail[];
  findings: Finding[];
  selectedFinding: Finding | null;
  onSelectFinding: (finding: Finding) => void;
}

export const CodeExplorer: React.FC<CodeExplorerProps> = ({
  artifacts,
  findings,
  selectedFinding,
  onSelectFinding,
}) => {
  const [activePath, setActivePath] = useState<string>(
    selectedFinding?.file_path || artifacts[0]?.file_path || ""
  );

  useEffect(() => {
    if (selectedFinding?.file_path) {
      setActivePath(selectedFinding.file_path);
    } else if (!activePath && artifacts.length > 0) {
      setActivePath(artifacts[0].file_path);
    }
  }, [selectedFinding?.file_path, artifacts]);

  const activeArtifact = useMemo(
    () => artifacts.find((a) => a.file_path === activePath) || artifacts[0] || null,
    [artifacts, activePath]
  );

  const findingsByFile = useMemo(() => {
    const map: Record<string, Finding[]> = {};
    for (const f of findings) {
      if (!f.dismissed) {
        if (!map[f.file_path]) map[f.file_path] = [];
        map[f.file_path].push(f);
      }
    }
    return map;
  }, [findings]);

  const activeFileFindings = useMemo(
    () => (activeArtifact ? findingsByFile[activeArtifact.file_path] || [] : []),
    [activeArtifact, findingsByFile]
  );

  const lines = useMemo(
    () => (activeArtifact?.content ?? "").split(/\r?\n/),
    [activeArtifact]
  );

  if (artifacts.length === 0) {
    return (
      <div className="hope-card p-12 text-center text-muted-foreground text-xs">
        No source files stored for this submission yet.
      </div>
    );
  }

  return (
    <div className="hope-card overflow-hidden grid grid-cols-1 lg:grid-cols-12">
      {/* Left Rail: Repository File Tree */}
      <div className="lg:col-span-4 border-b lg:border-b-0 lg:border-r border-border bg-muted/15 flex flex-col">
        <div className="px-4 py-3 border-b border-border flex items-center justify-between">
          <div className="flex items-center gap-2 text-xs font-bold font-display text-foreground">
            <FolderOpen className="w-4 h-4 text-primary" />
            <span>Workspace Files ({artifacts.length})</span>
          </div>
          <span className="text-[10px] font-mono text-muted-foreground">AST Parsed</span>
        </div>

        <div className="divide-y divide-border max-h-[560px] overflow-y-auto">
          {artifacts.map((art) => {
            const fileFindings = findingsByFile[art.file_path] || [];
            const isSelected = activeArtifact?.file_path === art.file_path;
            return (
              <button
                key={art.id}
                type="button"
                onClick={() => setActivePath(art.file_path)}
                className={`w-full px-4 py-3 text-left flex items-center justify-between gap-2 transition-colors ${
                  isSelected
                    ? "bg-secondary/90 border-l-4 border-l-[#3A57E8]"
                    : "hover:bg-muted/30"
                }`}
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <FileCode2
                      className={`w-4 h-4 shrink-0 ${
                        isSelected ? "text-primary" : "text-muted-foreground"
                      }`}
                    />
                    <span className="font-mono text-xs font-semibold text-foreground truncate">
                      {art.file_path}
                    </span>
                  </div>
                  <div className="text-[10px] font-mono text-muted-foreground mt-0.5 pl-6">
                    {art.language} &middot; {art.symbols?.length ?? 0} symbols &middot;{" "}
                    {(art.size_bytes / 1024).toFixed(1)} KB
                  </div>
                </div>

                {fileFindings.length > 0 ? (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-[#C03221]/15 text-[#C03221] dark:text-[#FC5A5A] shrink-0">
                    <ShieldAlert className="w-3 h-3" />
                    {fileFindings.length}
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-[#1AA053]/15 text-[#1AA053] dark:text-emerald-400 shrink-0">
                    <CheckCircle2 className="w-3 h-3" />
                    Clean
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>

      {/* Right Panel: Line-Numbered Source Viewer with Interactive Finding Markers */}
      <div className="lg:col-span-8 flex flex-col bg-card">
        <div className="px-4 py-3 border-b border-border bg-muted/25 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-mono text-xs font-semibold text-foreground">
            <FileCode2 className="w-4 h-4 text-primary" />
            <span>{activeArtifact?.file_path}</span>
            <span className="text-[10px] px-2 py-0.5 rounded bg-secondary text-primary uppercase">
              {activeArtifact?.language}
            </span>
          </div>

          <div className="text-[11px] font-mono text-muted-foreground">
            {lines.length} lines &middot;{" "}
            {activeFileFindings.length > 0 ? (
              <span className="text-[#C03221] dark:text-[#FC5A5A] font-semibold">
                {activeFileFindings.length} active flaw(s) highlighted
              </span>
            ) : (
              <span className="text-[#1AA053] dark:text-emerald-400 font-semibold">
                Zero active flaws
              </span>
            )}
          </div>
        </div>

        {/* Interactive Code Lines */}
        <div className="max-h-[520px] overflow-auto bg-[#111113] text-zinc-200 font-mono text-xs leading-6">
          {lines.map((lineText, idx) => {
            const lineNum = idx + 1;
            const lineFindings = activeFileFindings.filter(
              (f) => lineNum >= f.line_start && lineNum <= Math.max(f.line_start, f.line_end)
            );
            const firstMatch = lineFindings[0];
            const isStartOfFinding = activeFileFindings.filter(
              (f) => f.line_start === lineNum
            );
            const isCritical = lineFindings.some(
              (f) => f.severity === "CRITICAL" || f.severity === "HIGH"
            );

            return (
              <div
                key={lineNum}
                onClick={() => {
                  if (firstMatch) onSelectFinding(firstMatch);
                }}
                className={`group flex items-start px-3 transition-colors ${
                  lineFindings.length > 0
                    ? isCritical
                      ? "bg-[#FC5A5A]/15 border-l-4 border-l-[#FC5A5A] cursor-pointer hover:bg-[#FC5A5A]/25"
                      : "bg-[#F16A1B]/15 border-l-4 border-l-[#F16A1B] cursor-pointer hover:bg-[#F16A1B]/25"
                    : "border-l-4 border-l-transparent hover:bg-white/[0.03]"
                }`}
              >
                <span className="w-10 shrink-0 select-none text-right pr-3 text-zinc-500 text-[11px]">
                  {lineNum}
                </span>
                <pre className="flex-1 whitespace-pre overflow-x-visible">
                  {lineText || " "}
                </pre>
                {isStartOfFinding.length > 0 && (
                  <div className="flex items-center gap-1.5 pl-2 shrink-0 py-0.5">
                    {isStartOfFinding.map((f) => (
                      <button
                        key={f.id}
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectFinding(f);
                        }}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#FC5A5A] text-white text-[10px] font-bold hover:opacity-90"
                        title={`Inspect ${f.title}`}
                      >
                        <span>
                          {f.cwe_id} &middot; {f.severity}
                        </span>
                        <ArrowUpRight className="w-3 h-3" />
                      </button>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {/* AST Symbols Footer */}
        <div className="px-4 py-2.5 border-t border-border bg-muted/20 flex flex-wrap items-center gap-2 text-[11px] font-mono text-muted-foreground">
          <span className="inline-flex items-center gap-1 text-foreground font-semibold">
            <Braces className="w-3.5 h-3.5 text-primary" />
            <span>AST Symbols:</span>
          </span>
          {activeArtifact?.symbols && activeArtifact.symbols.length > 0 ? (
            activeArtifact.symbols.map((sym, i) => (
              <span
                key={`${sym.name}-${i}`}
                className="px-2 py-0.5 rounded bg-secondary text-primary text-[10px]"
              >
                {sym.name} (L{sym.start_line}&ndash;{sym.end_line})
              </span>
            ))
          ) : (
            <span>Top-level module scope</span>
          )}
        </div>
      </div>
    </div>
  );
};

export default CodeExplorer;
