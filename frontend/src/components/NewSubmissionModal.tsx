import React, { useState } from "react";
import { X, Code2, UploadCloud, GitBranch, FolderOpen, AlertCircle, Loader2, Sparkles } from "lucide-react";
import { api } from "../api/client";
import { Submission } from "../types";
import { Button } from "@/components/ui/button";

const isTauriDesktop = () =>
  typeof window !== "undefined" && Boolean((window as any).__TAURI_INTERNALS__);

interface NewSubmissionModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (sub: Submission) => void;
}

export const NewSubmissionModal: React.FC<NewSubmissionModalProps> = ({
  isOpen,
  onClose,
  onSuccess,
}) => {
  const [tab, setTab] = useState<"snippet" | "folder" | "upload" | "repo">("snippet");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Form states
  const [code, setCode] = useState(
    'import sqlite3\n\ndef get_user(user_id):\n    conn = sqlite3.connect("app.db")\n    cur = conn.cursor()\n    # Flaw: f-string string concatenation in query\n    cur.execute(f"SELECT * FROM users WHERE id = \'{user_id}\'")\n    return cur.fetchone()\n'
  );
  const [language, setLanguage] = useState("python");
  const [filename, setFilename] = useState("service.py");
  const [repoUrl, setRepoUrl] = useState("");
  const [localFolderPath, setLocalFolderPath] = useState("");
  const [folderFiles, setFolderFiles] = useState<File[]>([]);
  const [file, setFile] = useState<File | null>(null);

  if (!isOpen) return null;

  const handleBrowseNativeFolder = async () => {
    setError(null);
    try {
      const { open } = await import("@tauri-apps/plugin-dialog");
      const selected = await open({
        directory: true,
        multiple: false,
        title: "Select Project Folder to Audit",
      });
      if (typeof selected === "string" && selected) {
        setLocalFolderPath(selected);
        setFolderFiles([]);
      }
    } catch (err: any) {
      setError(err?.message || "Unable to open folder dialog; you can paste the folder path below.");
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      let sub: Submission;
      if (tab === "snippet") {
        if (!code.trim()) throw new Error("Please enter source code to analyze");
        sub = await api.submissions.createSnippet(code, language, filename);
      } else if (tab === "folder") {
        if (localFolderPath.trim()) {
          sub = await api.submissions.createLocalFolder(localFolderPath.trim());
        } else if (folderFiles.length > 0) {
          const rootName = ((folderFiles[0] as any).webkitRelativePath || "Local Folder").split("/")[0];
          sub = await api.submissions.createMultiUpload(folderFiles, rootName);
        } else {
          throw new Error("Please choose a local folder or paste a folder path");
        }
      } else if (tab === "repo") {
        if (!repoUrl.trim()) throw new Error("Please enter a valid Git repository URL");
        sub = await api.submissions.createRepo(repoUrl);
      } else {
        if (!file) throw new Error("Please select a file or .zip archive to upload");
        sub = await api.submissions.createUpload(file);
      }
      onSuccess(sub);
      onClose();
    } catch (err: any) {
      setError(err.message || "Failed to submit code for analysis");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm">
      <div className="hope-card max-w-xl w-full overflow-hidden shadow-2xl">
        {/* Header */}
        <div className="px-5 py-4 hope-header-gradient text-white flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-white/15 flex items-center justify-center">
              <Sparkles className="w-4 h-4 text-[#85F4FA]" />
            </div>
            <div>
              <h3 className="font-bold font-display text-sm">Start New Security Audit</h3>
              <p className="text-[11px] text-white/80 font-mono">
                AST Parser &rarr; Semgrep SAST &rarr; AI Corroboration &rarr; Docker Sandbox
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

        {/* Tab Selection */}
        <div className="flex border-b border-border bg-muted/20 px-5 pt-2 gap-1">
          <button
            type="button"
            onClick={() => setTab("snippet")}
            className={`flex items-center gap-2 px-3.5 py-2 text-xs font-medium border-b-2 transition-colors ${
              tab === "snippet"
                ? "border-[#3A57E8] text-primary font-semibold"
                : "border-transparent text-muted-foreground hover:text-foreground"
            }`}
          >
            <Code2 className="w-3.5 h-3.5" />
            <span>Code Snippet</span>
          </button>
          <button
            type="button"
            onClick={() => setTab("folder")}
            className={`flex items-center gap-2 px-3.5 py-2 text-xs font-medium border-b-2 transition-colors ${
              tab === "folder"
                ? "border-[#3A57E8] text-primary font-semibold"
                : "border-transparent text-muted-foreground hover:text-foreground"
            }`}
          >
            <FolderOpen className="w-3.5 h-3.5" />
            <span>Local Folder</span>
          </button>
          <button
            type="button"
            onClick={() => setTab("upload")}
            className={`flex items-center gap-2 px-3.5 py-2 text-xs font-medium border-b-2 transition-colors ${
              tab === "upload"
                ? "border-[#3A57E8] text-primary font-semibold"
                : "border-transparent text-muted-foreground hover:text-foreground"
            }`}
          >
            <UploadCloud className="w-3.5 h-3.5" />
            <span>File Upload</span>
          </button>
          <button
            type="button"
            onClick={() => setTab("repo")}
            className={`flex items-center gap-2 px-3.5 py-2 text-xs font-medium border-b-2 transition-colors ${
              tab === "repo"
                ? "border-[#3A57E8] text-primary font-semibold"
                : "border-transparent text-muted-foreground hover:text-foreground"
            }`}
          >
            <GitBranch className="w-3.5 h-3.5" />
            <span>Git Repository</span>
          </button>
        </div>

        {/* Form Body */}
        <form onSubmit={handleSubmit} className="p-5 space-y-4">
          {error && (
            <div className="p-3 rounded-lg bg-destructive/10 border border-destructive/25 text-destructive text-xs flex items-center gap-2 font-mono">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {tab === "snippet" && (
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-muted-foreground mb-1">
                    Programming Language
                  </label>
                  <select
                    value={language}
                    onChange={(e) => {
                      setLanguage(e.target.value);
                      if (e.target.value === "python") setFilename("service.py");
                      else if (e.target.value === "javascript") setFilename("service.js");
                      else if (e.target.value === "typescript") setFilename("service.ts");
                      else if (e.target.value === "java") setFilename("Service.java");
                      else setFilename("main.go");
                    }}
                    className="w-full bg-background border border-border rounded-lg px-3 py-2 text-xs text-foreground focus:outline-none focus:ring-2 focus:ring-primary/30 font-mono"
                  >
                    <option value="python">Python (.py)</option>
                    <option value="javascript">JavaScript (.js)</option>
                    <option value="typescript">TypeScript (.ts)</option>
                    <option value="java">Java (.java)</option>
                    <option value="go">Go (.go)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-muted-foreground mb-1">
                    Virtual Filename
                  </label>
                  <input
                    type="text"
                    value={filename}
                    onChange={(e) => setFilename(e.target.value)}
                    className="w-full bg-background border border-border rounded-lg px-3 py-2 text-xs text-foreground focus:outline-none focus:ring-2 focus:ring-primary/30 font-mono"
                    placeholder="service.py"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-muted-foreground mb-1">
                  Source Code Excerpt
                </label>
                <textarea
                  rows={7}
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  className="w-full bg-background border border-border rounded-lg p-3 text-xs font-mono text-foreground focus:outline-none focus:ring-2 focus:ring-primary/30 resize-none leading-relaxed"
                  placeholder="Paste vulnerable or candidate code snippet..."
                />
              </div>
            </div>
          )}

          {tab === "folder" && (
            <div className="space-y-3">
              <div className="border-2 border-dashed border-border rounded-xl p-5 text-center bg-secondary/30 space-y-3">
                <FolderOpen className="w-9 h-9 text-primary mx-auto" />
                <div>
                  <p className="text-xs text-foreground font-semibold">
                    Scan any local project folder completely offline
                  </p>
                  <p className="text-[11px] text-muted-foreground mt-1">
                    Automatically skips node_modules, .venv, .git, and binary files
                  </p>
                </div>

                {isTauriDesktop() ? (
                  <Button
                    type="button"
                    size="sm"
                    onClick={handleBrowseNativeFolder}
                    className="text-xs h-8 bg-[#3A57E8] hover:bg-[#344ED1] text-white"
                  >
                    Browse Windows Folder...
                  </Button>
                ) : (
                  <label className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#3A57E8] hover:bg-[#344ED1] text-white text-xs font-semibold cursor-pointer">
                    <FolderOpen className="w-3.5 h-3.5" />
                    <span>Select Folder</span>
                    <input
                      type="file"
                      {...({ webkitdirectory: "", directory: "" } as any)}
                      multiple
                      onChange={(e) => {
                        const list = Array.from(e.target.files || []);
                        setFolderFiles(list);
                        setLocalFolderPath("");
                      }}
                      className="hidden"
                    />
                  </label>
                )}
              </div>

              <div>
                <label className="block text-xs font-medium text-muted-foreground mb-1">
                  Or paste local directory path directly
                </label>
                <input
                  type="text"
                  value={localFolderPath}
                  onChange={(e) => {
                    setLocalFolderPath(e.target.value);
                    if (e.target.value) setFolderFiles([]);
                  }}
                  placeholder="C:\Projects\my-app"
                  className="w-full bg-background border border-border rounded-lg px-3 py-2 text-xs text-foreground focus:outline-none focus:ring-2 focus:ring-primary/30 font-mono"
                />
              </div>

              {folderFiles.length > 0 && (
                <div className="text-xs text-[#1AA053] dark:text-emerald-400 font-mono font-semibold">
                  Selected {folderFiles.length} file(s) from folder
                </div>
              )}
            </div>
          )}

          {tab === "upload" && (
            <div className="space-y-3">
              <div className="border-2 border-dashed border-border rounded-xl p-6 text-center hover:border-primary transition-colors bg-secondary/30">
                <UploadCloud className="w-9 h-9 text-primary mx-auto mb-2" />
                <p className="text-xs text-foreground font-semibold">
                  Select source file or project zip archive
                </p>
                <p className="text-[11px] text-muted-foreground mt-1 font-mono">
                  Supports .py, .js, .ts, .java, .go, or .zip
                </p>
                <input
                  type="file"
                  onChange={(e) => setFile(e.target.files?.[0] || null)}
                  className="mt-3 block w-full text-xs text-muted-foreground file:mr-3 file:py-1.5 file:px-3.5 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-[#3A57E8] file:text-white hover:file:bg-[#344ED1] cursor-pointer"
                />
              </div>
              {file && (
                <div className="text-xs text-[#1AA053] dark:text-emerald-400 font-mono font-semibold">
                  Selected: {file.name} ({(file.size / 1024).toFixed(1)} KB)
                </div>
              )}
            </div>
          )}

          {tab === "repo" && (
            <div className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-muted-foreground mb-1">
                  Git Repository Clone URL
                </label>
                <input
                  type="url"
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                  placeholder="https://github.com/org/repo.git"
                  className="w-full bg-background border border-border rounded-lg px-3 py-2 text-xs text-foreground focus:outline-none focus:ring-2 focus:ring-primary/30 font-mono"
                />
                <p className="text-[11px] text-muted-foreground mt-1.5">
                  SecureCode AI performs a depth=1 shallow clone inside an isolated workspace.
                </p>
              </div>
            </div>
          )}

          {/* Footer Actions */}
          <div className="pt-3 border-t border-border flex items-center justify-end gap-2.5">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onClose}
              className="text-xs h-9"
            >
              Cancel
            </Button>
            <Button
              type="submit"
              size="sm"
              disabled={loading}
              className="text-xs h-9 px-4 gap-1.5 bg-[#3A57E8] hover:bg-[#344ED1] text-white shadow-hope-primary"
            >
              {loading ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Launching Audit...</span>
                </>
              ) : (
                <span>Launch Pipeline Audit</span>
              )}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
};

export default NewSubmissionModal;
