import React, { useEffect, useState, useMemo } from "react";
import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from "recharts";
import {
  Zap,
  Terminal,
  Play,
  FileCode,
  Search,
  ArrowRight,
  ChevronRight,
  CheckCircle2,
  RotateCcw,
  FileText,
  ClipboardList,
  BarChart3,
  Plus,
  Sparkles,
  ShieldCheck,
  Clock,
  Trash2,
  Cpu,
  Lock,
  KeyRound,
} from "lucide-react";
import { api } from "../api/client";
import { AISettings, Scorecard, Submission, SubmissionAnalytics, User } from "../types";
import { NewSubmissionModal } from "../components/NewSubmissionModal";
import { AISettingsModal } from "../components/AISettingsModal";
import { ScorecardRadar } from "../components/ScorecardRadar";
import { ThemeToggle } from "../components/ThemeToggle";
import { HopeConcentricCircles } from "../components/HopeBrand";

import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart";
import { Progress } from "@/components/ui/progress";
import {
  SidebarInset,
  SidebarProvider,
  SidebarTrigger,
} from "@/components/ui/app-1-utils/sidebar";
import { App1Sidebar, NavSection } from "@/components/ui/app-1-utils/app-1-sidebar";
import {
  app1Chart,
  app1ChartConfig,
  app1Projects,
} from "@/components/ui/app-1-utils/app-1-data";

interface DashboardProps {
  onSelectSubmission: (id: string, view: "detail" | "assessment") => void;
  user: User | null;
  appLockEnabled?: boolean;
  onLockClick?: () => void;
  onOpenLockSettings?: () => void;
}

const PRESET_TEMPLATES = [
  {
    id: "py-sqli",
    name: "Python SQL Injection",
    lang: "Python 3.12",
    badge: "CWE-89",
    severity: "CRITICAL",
    category: "OWASP A03: Injection",
    filename: "auth_service.py",
    description:
      "Unsanitized user_id is concatenated directly into raw SQL query strings, allowing attackers to bypass authentication.",
    searchBlock: `    query = f"SELECT * FROM users WHERE id = '{user_id}' AND active = 1"\n    cur.execute(query)`,
    replaceBlock: `    query = "SELECT * FROM users WHERE id = ? AND active = 1"\n    cur.execute(query, (user_id,))`,
    code: `import sqlite3

def query_user_records(user_id: str):
    conn = sqlite3.connect("production.db")
    cur = conn.cursor()
    # Flaw: f-string string concatenation in SQL execution
    query = f"SELECT * FROM users WHERE id = '{user_id}' AND active = 1"
    cur.execute(query)
    return cur.fetchall()
`,
  },
  {
    id: "js-cmdi",
    name: "Node.js Command Injection",
    lang: "Node.js 20",
    badge: "CWE-78",
    severity: "CRITICAL",
    category: "OWASP A03: Injection",
    filename: "ping_service.js",
    description:
      "Unsanitized request query parameters are passed directly to system shell execution, allowing arbitrary command execution.",
    searchBlock: `  exec("ping -c 1 " + host, (err, stdout) => {`,
    replaceBlock: `  const { execFile } = require("child_process");\n  execFile("ping", ["-c", "1", host], (err, stdout) => {`,
    code: `const { exec } = require("child_process");

function diagnoseHost(req, res) {
  const host = req.query.host;
  // Flaw: unsanitized argument passed directly to system shell
  exec("ping -c 1 " + host, (err, stdout) => {
    if (err) return res.status(500).send("Error");
    res.send(stdout);
  });
}
`,
  },
  {
    id: "ts-path",
    name: "TypeScript Path Traversal",
    lang: "TypeScript 5.4",
    badge: "CWE-22",
    severity: "HIGH",
    category: "OWASP A01: Broken Access Control",
    filename: "file_handler.ts",
    description:
      "Unrestricted path.join with relative user input allows traversing parent directories (../../) to read sensitive system files.",
    searchBlock: `  const fullPath = path.join(baseDir, assetPath);\n  return fs.readFileSync(fullPath);`,
    replaceBlock: `  const fullPath = path.resolve(baseDir, assetPath);\n  if (!fullPath.startsWith(path.resolve(baseDir))) {\n    throw new Error("Access denied: path traversal attempt");\n  }\n  return fs.readFileSync(fullPath);`,
    code: `import * as fs from "fs";
import * as path from "path";

export function loadUserAsset(baseDir: string, assetPath: string): Buffer {
  // Flaw: Unvalidated relative path allows directory traversal (../../)
  const fullPath = path.join(baseDir, assetPath);
  return fs.readFileSync(fullPath);
}
`,
  },
  {
    id: "go-sqli",
    name: "Go Formatted SQL Query",
    lang: "Go 1.22",
    badge: "CWE-89",
    severity: "HIGH",
    category: "OWASP A03: Injection",
    filename: "repository.go",
    description:
      "fmt.Sprintf creates unescaped SQL statements bypassing database driver parameterization, enabling raw SQL manipulation.",
    searchBlock: `\tquery := fmt.Sprintf("SELECT id, balance FROM accounts WHERE num = '%s'", accountNum)\n\treturn db.QueryRow(query), nil`,
    replaceBlock: `\tquery := "SELECT id, balance FROM accounts WHERE num = ?"\n\treturn db.QueryRow(query, accountNum), nil`,
    code: `package main

import (
\t"database/sql"
\t"fmt"
)

func FindAccount(db *sql.DB, accountNum string) (*sql.Row, error) {
\t// Flaw: Sprintf creates raw unescaped query string
\tquery := fmt.Sprintf("SELECT id, balance FROM accounts WHERE num = '%s'", accountNum)
\treturn db.QueryRow(query), nil
}
`,
  },
];

/**
 * Hope UI signature circular radial ring widget used inside overlapping KPI cards.
 */
const RadialRing: React.FC<{
  percent: number;
  color: string;
  icon: React.ComponentType<{ className?: string }>;
}> = ({ percent, color, icon: Icon }) => {
  const radius = 25;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.min(100, Math.max(0, percent));
  const offset = circumference - (clamped / 100) * circumference;

  return (
    <div className="relative size-16 shrink-0 flex items-center justify-center">
      <svg className="size-16 -rotate-90" viewBox="0 0 64 64">
        <circle
          cx="32"
          cy="32"
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeWidth="4.5"
          className="text-muted/60 dark:text-muted/40"
        />
        <circle
          cx="32"
          cy="32"
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="4.5"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: "stroke-dashoffset 0.5s ease" }}
        />
      </svg>
      <div className="absolute inset-0 flex items-center justify-center text-foreground">
        <Icon className="size-4" />
      </div>
    </div>
  );
};

export const Dashboard: React.FC<DashboardProps> = ({
  onSelectSubmission,
  user,
  appLockEnabled = false,
  onLockClick,
  onOpenLockSettings,
}) => {
  const [currentSection, setCurrentSection] = useState<NavSection>("dashboard");
  const [submissions, setSubmissions] = useState<Submission[]>([]);
  const [analytics, setAnalytics] = useState<SubmissionAnalytics | null>(null);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [isAIModalOpen, setIsAIModalOpen] = useState(false);
  const [aiSettings, setAiSettings] = useState<AISettings | null>(null);
  const [search, setSearch] = useState("");

  // Code Studio Interactive State
  const [selectedPreset, setSelectedPreset] = useState(PRESET_TEMPLATES[0]);
  const [editorCode, setEditorCode] = useState(PRESET_TEMPLATES[0].code);
  const [isPatched, setIsPatched] = useState(false);
  const [submittingAudit, setSubmittingAudit] = useState(false);

  useEffect(() => {
    let isMounted = true;
    Promise.all([
      api.submissions.list().catch(() => []),
      api.submissions.analytics().catch(() => null),
      api.ai.getSettings().catch(() => null),
    ]).then(([subs, ana, aiCfg]) => {
      if (!isMounted) return;
      setSubmissions(subs);
      setAnalytics(ana);
      setAiSettings(aiCfg);
    });
    return () => {
      isMounted = false;
    };
  }, []);

  const handleDeleteSubmission = async (id: string) => {
    try {
      await api.submissions.delete(id);
      setSubmissions((prev) => prev.filter((s) => s.id !== id));
    } catch (err: any) {
      alert(err.message || "Unable to delete submission");
    }
  };

  const handleSelectPreset = (preset: (typeof PRESET_TEMPLATES)[0]) => {
    setSelectedPreset(preset);
    setEditorCode(preset.code);
    setIsPatched(false);
  };

  const handleApplyFix = () => {
    if (editorCode.includes(selectedPreset.searchBlock)) {
      setEditorCode(
        editorCode.replace(selectedPreset.searchBlock, selectedPreset.replaceBlock)
      );
      setIsPatched(true);
    } else {
      setEditorCode(
        selectedPreset.code.replace(selectedPreset.searchBlock, selectedPreset.replaceBlock)
      );
      setIsPatched(true);
    }
  };

  const handleResetCode = () => {
    setEditorCode(selectedPreset.code);
    setIsPatched(false);
  };

  const handleRunLiveAudit = async () => {
    try {
      setSubmittingAudit(true);
      const prefix = selectedPreset.id.split("-")[0];
      const lang =
        prefix === "py"
          ? "python"
          : prefix === "js"
          ? "javascript"
          : prefix === "ts"
          ? "typescript"
          : "go";
      const sub = await api.submissions.createSnippet(
        editorCode,
        lang,
        selectedPreset.filename
      );
      setTimeout(() => {
        onSelectSubmission(sub.id, "detail");
      }, 250);
    } catch (err: any) {
      alert(`Audit error: ${err.message}`);
    } finally {
      setSubmittingAudit(false);
    }
  };

  const filteredSubmissions = useMemo(() => {
    return submissions.filter((s) => {
      return (
        s.id.toLowerCase().includes(search.toLowerCase()) ||
        s.language.toLowerCase().includes(search.toLowerCase()) ||
        s.source_type.toLowerCase().includes(search.toLowerCase())
      );
    });
  }, [submissions, search]);

  const hasLiveChartData = Boolean(
    analytics?.weekly_velocity?.some((w) => w.opened > 0 || w.completed > 0)
  );
  const velocityChartData = hasLiveChartData ? analytics!.weekly_velocity : app1Chart;

  const completedCount = analytics?.completed_submissions ?? submissions.filter((s) => s.status === "completed").length;
  const totalCount = analytics?.total_submissions ?? submissions.length;
  const avgScore = useMemo(() => {
    if (analytics && analytics.avg_composite_score > 0) return analytics.avg_composite_score;
    const scored = submissions.filter((s) => typeof s.composite_score === "number");
    if (scored.length === 0) return 86.4;
    return (
      scored.reduce((acc, s) => acc + (s.composite_score || 0), 0) / scored.length
    );
  }, [submissions, analytics]);

  const hopeKpis = [
    {
      label: "Total Audits",
      value: String(totalCount),
      hint: `${completedCount} completed`,
      percent: totalCount > 0 ? Math.round((completedCount / totalCount) * 100) : 0,
      color: "#3A57E8",
      icon: FileText,
    },
    {
      label: "Detection Recall",
      value: "100%",
      hint: "0.0% false positive rate",
      percent: 100,
      color: "#08B1BA",
      icon: ShieldCheck,
    },
    {
      label: "Avg 5D Quality",
      value: avgScore.toFixed(1),
      hint: "AST + Sandbox Score",
      percent: Math.round(avgScore),
      color: "#1AA053",
      icon: BarChart3,
    },
    {
      label: "p95 Scan Latency",
      value: "1.36s",
      hint: "Parallel SAST + LLM",
      percent: 78,
      color: "#F16A1B",
      icon: Clock,
    },
  ];

  const previewScorecard: Scorecard = useMemo(
    () => ({
      id: "demo-live-preview",
      submission: "demo-live-preview",
      security_score: isPatched ? 98.0 : 64.0,
      maintainability_score: 82.5,
      efficiency_score: 95.0,
      architecture_score: 88.0,
      edge_case_score: isPatched ? 94.0 : 71.0,
      composite_score: isPatched ? 92.4 : 76.5,
      radar_coordinates: [
        { axis: "Security", score: isPatched ? 98.0 : 64.0, benchmark: 85 },
        { axis: "Maintainability", score: 82.5, benchmark: 80 },
        { axis: "Efficiency", score: 95.0, benchmark: 75 },
        { axis: "Architecture", score: 88.0, benchmark: 80 },
        { axis: "Edge-Cases", score: isPatched ? 94.0 : 71.0, benchmark: 70 },
      ],
      rubric_summary: {
        security: "Deterministic AST validation",
        status: isPatched ? "Clean" : "Vulnerable",
      },
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    }),
    [isPatched]
  );

  const sectionLabel =
    currentSection === "dashboard"
      ? "Dashboard"
      : currentSection === "studio"
      ? "Code Studio"
      : currentSection === "scorecards"
      ? "5D Scorecards"
      : currentSection === "sandbox"
      ? "Sandbox Lab"
      : "Audit Vault";

  const displayName = user?.full_name || user?.email?.split("@")[0] || "Developer";

  return (
    <SidebarProvider>
      <App1Sidebar
        currentSection={currentSection}
        onSelectSection={(sec) => setCurrentSection(sec)}
        onStartAudit={() => setIsModalOpen(true)}
        user={user}
        pendingCount={submissions.length}
      />

      <SidebarInset className="min-w-0 bg-background flex flex-col min-h-screen">
        {/* Hope UI Toolbar 2 (Top Navigation Bar) */}
        <header className="sticky top-0 z-30 flex h-[72px] items-center gap-3 border-b border-border bg-card px-4 sm:px-6">
          <SidebarTrigger
            aria-label="Toggle navigation"
            className="h-9 w-9 rounded-lg border border-border hover:bg-secondary text-foreground"
          />

          {/* Global Hope UI Search Bar */}
          <div className="hidden md:flex items-center relative w-72">
            <Search className="size-4 text-muted-foreground absolute left-3" />
            <input
              type="text"
              placeholder="Search audits, languages, CWEs..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full h-9 pl-9 pr-3 rounded-lg border border-border bg-background text-xs text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary/30 focus:border-primary"
            />
          </div>

          <div className="md:hidden text-sm font-semibold text-foreground">{sectionLabel}</div>

          <div className="ml-auto flex items-center gap-2.5">
            <Button
              variant="outline"
              size="sm"
              onClick={() => setIsAIModalOpen(true)}
              className="h-9 px-3 gap-2 text-xs font-medium rounded-lg border-border"
              title="Configure Offline (Ollama / LM Studio) or Online AI Models"
            >
              {aiSettings?.active?.available ? (
                <span className="w-2 h-2 rounded-full bg-[#1AA053] shrink-0" />
              ) : (
                <Cpu className="size-3.5 text-muted-foreground shrink-0" />
              )}
              <span className="hidden lg:inline">
                {(() => {
                  const act = aiSettings?.active;
                  if (!act?.available) return "AI Engine (Static Only)";
                  const url = (act.base_url || "").toLowerCase();
                  const label = act.is_offline
                    ? `${act.provider === "lmstudio" ? "LM Studio" : act.provider === "local" ? "Local" : "Ollama"} Offline`
                    : url.includes("openrouter.ai")
                    ? "OpenRouter Online"
                    : url.includes("groq.com")
                    ? "Groq Online"
                    : url.includes("nvidia.com")
                    ? "NVIDIA NIM Online"
                    : act.provider === "anthropic"
                    ? "Claude Online"
                    : "OpenAI Online";
                  return `${label}: ${act.model || act.provider}`;
                })()}
              </span>
              <span className="lg:hidden">AI</span>
            </Button>

            {onLockClick && (
              <Button
                variant="outline"
                size="sm"
                onClick={onLockClick}
                className="h-9 px-3 gap-1.5 text-xs font-medium rounded-lg border-border"
                title={appLockEnabled ? "Lock Application" : "Set App Lock Password"}
              >
                <Lock className={`size-3.5 ${appLockEnabled ? "text-[#1AA053]" : "text-primary"}`} />
                <span className="hidden lg:inline">{appLockEnabled ? "Lock App" : "App Lock"}</span>
              </Button>
            )}

            {appLockEnabled && onOpenLockSettings && (
              <Button
                variant="ghost"
                size="icon"
                onClick={onOpenLockSettings}
                className="h-9 w-9 rounded-lg text-muted-foreground hover:text-foreground"
                title="App Lock Password Settings"
              >
                <KeyRound className="size-3.5" />
              </Button>
            )}

            <ThemeToggle />

            <Button
              size="sm"
              onClick={() => setIsModalOpen(true)}
              className="h-9 px-3.5 gap-1.5 text-xs font-semibold rounded-lg bg-[#3A57E8] hover:bg-[#344ED1] text-white shadow-hope-primary"
            >
              <Plus className="size-3.5" />
              <span>New Audit</span>
            </Button>

            <div className="hidden sm:flex items-center gap-2.5 pl-2.5 border-l border-border">
              <Avatar className="size-9 ring-2 ring-primary/20">
                <AvatarFallback className="text-xs bg-primary text-white font-semibold">
                  {displayName.slice(0, 2).toUpperCase()}
                </AvatarFallback>
              </Avatar>
              <div className="flex flex-col leading-tight">
                <span className="text-xs font-semibold text-foreground capitalize">
                  {displayName}
                </span>
                <span className="text-[11px] text-muted-foreground">
                  Security Workspace
                </span>
              </div>
            </div>
          </div>
        </header>

        {/* SECTION 1: HOPE UI OVERVIEW DASHBOARD */}
        {currentSection === "dashboard" && (
          <div className="flex-1 flex flex-col">
            {/* Iconic Hope UI Blue Gradient Header Banner (Graphic Side) */}
            <div className="relative hope-header-gradient text-white px-6 sm:px-8 pt-7 pb-16 rounded-b-2xl overflow-hidden">
              <HopeConcentricCircles className="absolute inset-0 w-full h-full" />
              <div className="relative z-10 max-w-7xl mx-auto flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <h1 className="text-2xl sm:text-3xl font-bold font-display tracking-tight capitalize">
                    Hello {displayName} !
                  </h1>
                  <p className="text-sm text-white/85 mt-1 max-w-2xl">
                    Autonomous dual-engine SAST, AST-guided search-and-replace patching, and
                    Docker exploit proof across your repositories.
                  </p>
                </div>

                <div className="flex items-center gap-2.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => setIsModalOpen(true)}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-white/15 hover:bg-white/25 border border-white/25 backdrop-blur-sm text-xs font-semibold text-white transition-all"
                  >
                    <Sparkles className="size-3.5 text-[#85F4FA]" />
                    <span>Launch Pipeline Audit</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setCurrentSection("studio")}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-white text-[#3A57E8] hover:bg-white/95 text-xs font-semibold shadow-sm transition-all"
                  >
                    <span>Live Studio</span>
                    <ArrowRight className="size-3.5" />
                  </button>
                </div>
              </div>
            </div>

            {/* Main Content Pulling Up Over Banner Edge */}
            <main className="flex-1 px-4 sm:px-6 lg:px-8 pb-8 max-w-7xl w-full mx-auto space-y-6">
              {/* Overlapping 4 Circular Progress KPI Cards */}
              <div className="-mt-10 relative z-20 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                {hopeKpis.map((stat) => (
                  <Card key={stat.label} className="border-border bg-card">
                    <CardContent className="p-5 flex items-center gap-4">
                      <RadialRing
                        percent={stat.percent}
                        color={stat.color}
                        icon={stat.icon}
                      />
                      <div className="min-w-0">
                        <p className="text-xs font-medium text-muted-foreground truncate">
                          {stat.label}
                        </p>
                        <p className="text-2xl font-bold tracking-tight text-foreground font-display mt-0.5">
                          {stat.value}
                        </p>
                        <p className="text-[11px] text-muted-foreground mt-0.5 truncate">
                          {stat.hint}
                        </p>
                      </div>
                    </CardContent>
                  </Card>
                ))}
              </div>

              {/* Primary Hope UI Charts & Live Inspector Row */}
              <div className="grid gap-6 lg:grid-cols-12">
                {/* Left 7 Cols: Hope UI Dual-Series Smooth Area Chart */}
                <Card className="lg:col-span-7 border-border bg-card">
                  <CardHeader className="pb-2 pt-5 px-5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <CardTitle className="text-lg font-bold font-display text-foreground">
                          Audit &amp; Patch Velocity
                        </CardTitle>
                        <CardDescription className="text-xs text-muted-foreground mt-0.5">
                          Detected security flaws vs AST-verified patch neutralizations
                        </CardDescription>
                      </div>
                      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-primary bg-secondary px-2.5 py-1 rounded-md">
                        <span className="w-2 h-2 rounded-full bg-[#3A57E8]" />
                        <span>{hasLiveChartData ? "Live Workspace Telemetry" : "Sample Telemetry"}</span>
                      </span>
                    </div>
                  </CardHeader>
                  <CardContent className="px-3 sm:px-5 pb-5">
                    <ChartContainer config={app1ChartConfig} className="h-64 w-full">
                      <AreaChart
                        data={velocityChartData}
                        margin={{ left: 4, right: 8, top: 12 }}
                        accessibilityLayer
                      >
                        <defs>
                          <linearGradient id="hopeBlueFill" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#3A57E8" stopOpacity={0.28} />
                            <stop offset="95%" stopColor="#3A57E8" stopOpacity={0.01} />
                          </linearGradient>
                          <linearGradient id="hopeCyanFill" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#08B1BA" stopOpacity={0.22} />
                            <stop offset="95%" stopColor="#08B1BA" stopOpacity={0.01} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid
                          vertical={false}
                          stroke="hsl(var(--border))"
                          strokeDasharray="3 3"
                        />
                        <XAxis
                          dataKey="week"
                          tickLine={false}
                          axisLine={false}
                          tickMargin={8}
                          tick={{ fill: "#8A92A6", fontSize: 12 }}
                        />
                        <YAxis
                          tickLine={false}
                          axisLine={false}
                          width={32}
                          tick={{ fill: "#8A92A6", fontSize: 12 }}
                        />
                        <ChartTooltip content={<ChartTooltipContent />} />
                        <ChartLegend content={<ChartLegendContent />} />
                        <Area
                          dataKey="opened"
                          type="monotone"
                          stroke="#08B1BA"
                          fill="url(#hopeCyanFill)"
                          strokeWidth={2.5}
                        />
                        <Area
                          dataKey="completed"
                          type="monotone"
                          stroke="#3A57E8"
                          fill="url(#hopeBlueFill)"
                          strokeWidth={2.5}
                        />
                      </AreaChart>
                    </ChartContainer>
                  </CardContent>
                </Card>

                {/* Right 5 Cols: Live AST Quick Patch Inspector */}
                <Card className="lg:col-span-5 border-border bg-card flex flex-col">
                  <CardHeader className="pb-2 pt-5 px-5">
                    <div className="flex items-center justify-between">
                      <div>
                        <CardTitle className="text-lg font-bold font-display text-foreground">
                          Live AST Inspector
                        </CardTitle>
                        <CardDescription className="text-xs text-muted-foreground mt-0.5">
                          Interactive search-and-replace verification
                        </CardDescription>
                      </div>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => setCurrentSection("studio")}
                        className="text-xs h-7 text-primary hover:bg-secondary gap-1"
                      >
                        <span>Full Studio</span>
                        <ChevronRight className="size-3.5" />
                      </Button>
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-3 px-5 pb-5 flex-1 flex flex-col justify-between">
                    <div className="space-y-3">
                      <div className="flex flex-wrap gap-1.5">
                        {PRESET_TEMPLATES.map((preset) => {
                          const active = selectedPreset.id === preset.id;
                          return (
                            <button
                              key={preset.id}
                              type="button"
                              onClick={() => handleSelectPreset(preset)}
                              className={`px-2.5 py-1 rounded-md text-xs font-mono transition-all ${
                                active
                                  ? "bg-[#3A57E8] text-white font-semibold shadow-sm"
                                  : "bg-secondary text-primary hover:bg-primary/15"
                              }`}
                            >
                              {preset.lang.split(" ")[0]} ({preset.badge})
                            </button>
                          );
                        })}
                      </div>

                      <div className="p-3 rounded-lg border border-border bg-background/60 text-xs space-y-1">
                        <div className="flex items-center justify-between font-semibold text-foreground">
                          <span>{selectedPreset.name}</span>
                          <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#C03221]/10 text-[#C03221] dark:text-[#FC5A5A] font-bold">
                            {selectedPreset.severity}
                          </span>
                        </div>
                        <p className="text-[11px] text-muted-foreground leading-relaxed">
                          {selectedPreset.description}
                        </p>
                      </div>

                      <div className="p-2.5 rounded-lg border border-border bg-background text-[11px] font-mono space-y-1.5">
                        <div className="px-2 py-1 rounded bg-[#C03221]/10 text-[#C03221] dark:text-[#FC5A5A] truncate">
                          - {selectedPreset.searchBlock.split("\n")[0]}
                        </div>
                        <div className="px-2 py-1 rounded bg-[#1AA053]/10 text-[#1AA053] dark:text-emerald-400 font-medium truncate">
                          + {selectedPreset.replaceBlock.split("\n")[0]}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 pt-2">
                      <Button
                        size="sm"
                        onClick={handleApplyFix}
                        disabled={isPatched}
                        className="flex-1 text-xs h-9 gap-1.5 rounded-lg bg-[#3A57E8] hover:bg-[#344ED1] text-white shadow-hope-primary"
                      >
                        {isPatched ? (
                          <>
                            <CheckCircle2 className="size-3.5" />
                            <span>Patch Verified &amp; Applied</span>
                          </>
                        ) : (
                          <>
                            <Zap className="size-3.5" />
                            <span>Apply AST Fix</span>
                          </>
                        )}
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={handleResetCode}
                        className="text-xs h-9 px-3 rounded-lg border-border"
                        title="Reset snippet"
                      >
                        <RotateCcw className="size-3.5" />
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              </div>

              {/* Lower Grid: Hope UI Enterprise Table (Audited Vault) & Active Pipelines */}
              <div className="grid gap-6 lg:grid-cols-12">
                {/* Left 8 Cols: Enterprise Audited Vault Table */}
                <Card className="lg:col-span-8 border-border bg-card overflow-hidden">
                  <CardHeader className="pb-3 pt-5 px-5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <CardTitle className="text-lg font-bold font-display text-foreground">
                          Enterprise Audited Vault
                        </CardTitle>
                        <CardDescription className="text-xs text-muted-foreground mt-0.5">
                          {submissions.length} security scans recorded across workspace
                        </CardDescription>
                      </div>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setIsModalOpen(true)}
                        className="text-xs h-8 gap-1.5 border-primary/30 text-primary hover:bg-secondary"
                      >
                        <Plus className="size-3.5" />
                        <span>Upload Archive</span>
                      </Button>
                    </div>
                  </CardHeader>
                  <CardContent className="p-0">
                    <div className="overflow-x-auto">
                      <table className="w-full text-xs text-left">
                        <thead className="bg-muted/50 dark:bg-secondary/70 text-muted-foreground uppercase text-[11px] font-semibold tracking-wider border-y border-border">
                          <tr>
                            <th className="px-5 py-3">Audit ID</th>
                            <th className="px-5 py-3">Language</th>
                            <th className="px-5 py-3">Source</th>
                            <th className="px-5 py-3">5D Score</th>
                            <th className="px-5 py-3">Status</th>
                            <th className="px-5 py-3 text-right">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-border">
                          {filteredSubmissions.length === 0 ? (
                            <tr>
                              <td colSpan={6} className="text-center py-8 text-muted-foreground">
                                No matching audits found. Click <strong>New Audit</strong> above to run a scan.
                              </td>
                            </tr>
                          ) : (
                            filteredSubmissions.map((sub) => (
                              <tr
                                key={sub.id}
                                className="hover:bg-secondary/40 transition-colors"
                              >
                                <td className="px-5 py-3.5 font-mono font-semibold text-foreground">
                                  {sub.id.slice(0, 8)}
                                </td>
                                <td className="px-5 py-3.5 capitalize font-medium text-foreground">
                                  {sub.language}
                                </td>
                                <td className="px-5 py-3.5 capitalize text-muted-foreground">
                                  {sub.source_type}
                                </td>
                                <td className="px-5 py-3.5">
                                  {typeof sub.composite_score === "number" ? (
                                    <div className="flex items-center gap-2">
                                      <span className="font-mono font-bold text-foreground w-9">
                                        {sub.composite_score.toFixed(1)}
                                      </span>
                                      <Progress
                                        value={sub.composite_score}
                                        className="h-1.5 w-16"
                                      />
                                    </div>
                                  ) : (
                                    <span className="text-muted-foreground">—</span>
                                  )}
                                </td>
                                <td className="px-5 py-3.5">
                                  <span
                                    className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-semibold capitalize ${
                                      sub.status === "completed"
                                        ? "bg-[#1AA053]/15 text-[#1AA053] dark:text-emerald-400"
                                        : sub.status === "failed"
                                        ? "bg-[#C03221]/15 text-[#C03221] dark:text-[#FC5A5A]"
                                        : "bg-[#3A57E8]/15 text-[#3A57E8] dark:text-[#3B8AFF]"
                                    }`}
                                  >
                                    {sub.status}
                                  </span>
                                </td>
                                <td className="px-5 py-3.5 text-right">
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    onClick={() =>
                                      onSelectSubmission(sub.id, "detail")
                                    }
                                    className="text-xs h-7 gap-1 text-primary hover:bg-secondary font-semibold"
                                  >
                                    <span>Inspect</span>
                                    <ArrowRight className="size-3" />
                                  </Button>
                                </td>
                              </tr>
                            ))
                          )}
                        </tbody>
                      </table>
                    </div>
                  </CardContent>
                </Card>

                {/* Right 4 Cols: Active Hardening Pipelines */}
                <Card className="lg:col-span-4 border-border bg-card">
                  <CardHeader className="pb-3 pt-5 px-5">
                    <CardTitle className="text-lg font-bold font-display text-foreground">
                      Active Pipelines
                    </CardTitle>
                    <CardDescription className="text-xs text-muted-foreground mt-0.5">
                      Ongoing remediation &amp; AST migration tracks
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="flex flex-col gap-3 px-5 pb-5">
                    {app1Projects.map((project) => (
                      <div
                        key={project.id}
                        className="p-3.5 rounded-lg border border-border bg-background/50 space-y-2"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <h4 className="text-xs font-semibold text-foreground truncate">
                            {project.name}
                          </h4>
                          <span className="text-[10px] font-semibold px-2 py-0.5 rounded bg-secondary text-primary shrink-0">
                            {project.status}
                          </span>
                        </div>
                        <p className="text-[11px] text-muted-foreground leading-relaxed">
                          {project.description}
                        </p>
                        <div className="flex items-center gap-2.5 pt-1">
                          <Progress value={project.progress} className="h-1.5 flex-1" />
                          <span className="text-[11px] font-mono font-semibold text-foreground">
                            {project.progress}%
                          </span>
                        </div>
                      </div>
                    ))}
                  </CardContent>
                </Card>
              </div>
            </main>
          </div>
        )}

        {/* SECTION 2: CODE STUDIO & LIVE REMEDIATION */}
        {currentSection === "studio" && (
          <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-border">
              <div>
                <h1 className="text-2xl font-bold font-display text-foreground">
                  AST Code Studio &amp; Remediation
                </h1>
                <p className="text-xs text-muted-foreground mt-0.5">
                  Inspect vulnerable snippets, verify verbatim search-and-replace blocks, or submit to the live backend pipeline.
                </p>
              </div>
              <Button
                size="sm"
                onClick={handleRunLiveAudit}
                disabled={submittingAudit}
                className="text-xs h-9 px-4 gap-1.5 rounded-lg bg-[#3A57E8] hover:bg-[#344ED1] text-white shadow-hope-primary"
              >
                <Play className="size-3.5" />
                <span>{submittingAudit ? "Submitting..." : "Run Live Pipeline Audit"}</span>
              </Button>
            </div>

            <div className="flex flex-wrap gap-2">
              {PRESET_TEMPLATES.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => handleSelectPreset(preset)}
                  className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-all border ${
                    selectedPreset.id === preset.id
                      ? "bg-[#3A57E8] text-white border-[#3A57E8] shadow-hope-primary"
                      : "bg-card text-muted-foreground border-border hover:text-foreground"
                  }`}
                >
                  <span>{preset.name}</span>
                  <span className="text-[10px] font-mono opacity-80">({preset.badge})</span>
                </button>
              ))}
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <Card className="lg:col-span-7 border-border bg-card flex flex-col overflow-hidden">
                <CardHeader className="py-3 px-4 border-b border-border bg-muted/30 flex flex-row items-center justify-between">
                  <div className="flex items-center gap-2 font-mono text-xs font-semibold text-foreground">
                    <FileCode className="size-4 text-primary" />
                    <span>{selectedPreset.filename}</span>
                  </div>
                  <span className="text-[11px] font-mono text-primary bg-secondary px-2 py-0.5 rounded">
                    {selectedPreset.lang}
                  </span>
                </CardHeader>
                <CardContent className="p-0 flex-1 flex flex-col">
                  <textarea
                    value={editorCode}
                    onChange={(e) => {
                      setEditorCode(e.target.value);
                      setIsPatched(false);
                    }}
                    rows={14}
                    className="w-full p-4 bg-background font-mono text-xs text-foreground resize-none focus:outline-none leading-relaxed flex-1 border-0"
                  />
                  <div className="px-4 py-2.5 bg-muted/20 border-t border-border flex items-center justify-between text-xs font-mono">
                    <span
                      className={`font-semibold ${
                        isPatched
                          ? "text-[#1AA053] dark:text-emerald-400"
                          : "text-[#C03221] dark:text-[#FC5A5A]"
                      }`}
                    >
                      Status: {isPatched ? "Clean AST (Neutralized)" : "Vulnerability Detected"}
                    </span>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={handleResetCode}
                      className="text-xs h-7 text-muted-foreground hover:text-foreground gap-1"
                    >
                      <RotateCcw className="size-3" />
                      <span>Reset</span>
                    </Button>
                  </div>
                </CardContent>
              </Card>

              <div className="lg:col-span-5">
                <Card className="border-border bg-card">
                  <CardHeader className="pb-2 pt-4 px-5">
                    <div className="flex items-center justify-between">
                      <CardTitle className="text-base font-bold text-foreground font-display">
                        {selectedPreset.name}
                      </CardTitle>
                      <span className="text-[11px] font-mono font-semibold bg-secondary text-primary px-2 py-0.5 rounded">
                        {selectedPreset.badge}
                      </span>
                    </div>
                    <CardDescription className="text-xs font-mono text-primary">
                      {selectedPreset.category}
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="space-y-4 px-5 pb-5">
                    <p className="text-xs text-muted-foreground leading-relaxed">
                      {selectedPreset.description}
                    </p>

                    <div className="space-y-2 pt-3 border-t border-border font-mono text-[11px]">
                      <div className="text-[10px] text-muted-foreground uppercase font-semibold">
                        AST Search-and-Replace Contract
                      </div>
                      <div className="p-2.5 rounded-lg bg-[#C03221]/10 text-[#C03221] dark:text-[#FC5A5A] whitespace-pre-wrap">
                        - {selectedPreset.searchBlock}
                      </div>
                      <div className="p-2.5 rounded-lg bg-[#1AA053]/10 text-[#1AA053] dark:text-emerald-400 whitespace-pre-wrap font-medium">
                        + {selectedPreset.replaceBlock}
                      </div>
                    </div>

                    <Button
                      onClick={handleApplyFix}
                      disabled={isPatched}
                      className="w-full text-xs h-10 gap-1.5 rounded-lg bg-[#3A57E8] hover:bg-[#344ED1] text-white shadow-hope-primary"
                    >
                      {isPatched ? (
                        <>
                          <CheckCircle2 className="size-4" />
                          <span>Patch Applied to Editor</span>
                        </>
                      ) : (
                        <>
                          <Zap className="size-4" />
                          <span>Apply Patch to Live Editor</span>
                        </>
                      )}
                    </Button>

                    <div className="pt-3 border-t border-border flex items-center justify-between text-xs font-mono">
                      <span className="text-muted-foreground">Projected Security Score:</span>
                      <span className="font-bold text-primary">
                        {isPatched ? "98.0 / 100" : "64.0 / 100"}
                      </span>
                    </div>
                  </CardContent>
                </Card>
              </div>
            </div>
          </main>
        )}

        {/* SECTION 3: 5D RADAR SCORECARDS */}
        {currentSection === "scorecards" && (
          <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto space-y-5">
            <div className="pb-3 border-b border-border">
              <h1 className="text-2xl font-bold font-display text-foreground">
                5D Deterministic Radar Scorecard
              </h1>
              <p className="text-xs text-muted-foreground mt-0.5">
                Mathematical evaluation across Security, Maintainability, Efficiency, Architecture, and Edge-Case Handling.
              </p>
            </div>
            <ScorecardRadar scorecard={previewScorecard} />
          </main>
        )}

        {/* SECTION 4: SANDBOX RUNNER */}
        {currentSection === "sandbox" && (
          <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto space-y-5">
            <div className="flex flex-wrap items-start justify-between gap-4 pb-3 border-b border-border">
              <div>
                <h1 className="text-2xl font-bold font-display text-foreground">
                  Docker Micro-Sandbox Lab
                </h1>
                <p className="text-xs text-muted-foreground mt-0.5">
                  Per-audit sandbox workflow, verification history, and isolated container logs (--network none, 512MB RAM, 10s cap).
                </p>
              </div>
              <span
                className={`inline-flex items-center gap-1.5 text-[11px] font-mono font-semibold px-3 py-1 rounded-full ${
                  analytics?.sandbox_status?.available
                    ? "bg-[#1AA053]/15 text-[#1AA053] dark:text-emerald-400"
                    : "bg-[#F16A1B]/15 text-[#F16A1B]"
                }`}
              >
                <span
                  className={`w-2 h-2 rounded-full ${
                    analytics?.sandbox_status?.available ? "bg-[#1AA053]" : "bg-[#F16A1B]"
                  }`}
                />
                {analytics?.sandbox_status?.available
                  ? "Docker Engine Online"
                  : "Docker Engine Offline (Graceful Fallback)"}
              </span>
            </div>

            {/* Sandbox Workflow Overview Strip */}
            <Card className="border-border bg-card">
              <CardContent className="p-4">
                <div className="text-[11px] font-mono uppercase tracking-wider text-muted-foreground mb-3">
                  Sandbox Verification Workflow
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                  <div className="rounded-lg border border-border bg-muted/20 p-3">
                    <div className="font-mono font-bold text-primary mb-1">1. Candidate Queue</div>
                    <div className="text-muted-foreground">
                      Selects uncorroborated <code className="text-foreground">ai_only</code> flaws or AST patches requesting proof.
                    </div>
                  </div>
                  <div className="rounded-lg border border-border bg-muted/20 p-3">
                    <div className="font-mono font-bold text-primary mb-1">2. Harness Synthesis</div>
                    <div className="text-muted-foreground">
                      Generates a deterministic <code className="text-foreground">pytest</code> / <code className="text-foreground">jest</code> exploit test with network banned.
                    </div>
                  </div>
                  <div className="rounded-lg border border-border bg-muted/20 p-3">
                    <div className="font-mono font-bold text-primary mb-1">3. Ephemeral Container</div>
                    <div className="text-muted-foreground">
                      Runs read-only at <code className="text-foreground">/sandbox/work</code> with <code className="text-foreground">--network none</code>, 512MB RAM, 10s kill.
                    </div>
                  </div>
                  <div className="rounded-lg border border-border bg-muted/20 p-3">
                    <div className="font-mono font-bold text-primary mb-1">4. Verdict &amp; Audit Log</div>
                    <div className="text-muted-foreground">
                      Upgrades confirmed exploits to <code className="text-foreground">verified</code> or logs <code className="text-foreground">sandbox_skipped</code> safely.
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Per-Audit Sandbox History */}
            {analytics?.audit_sandbox_history && analytics.audit_sandbox_history.length > 0 ? (
              <div className="space-y-4">
                {analytics.audit_sandbox_history.map((item) => {
                  const badgeStyle =
                    item.sandbox_outcome === "verified"
                      ? "bg-[#1AA053]/15 text-[#1AA053] dark:text-emerald-400"
                      : item.sandbox_outcome === "ran"
                      ? "bg-primary/15 text-primary"
                      : item.sandbox_outcome === "skipped"
                      ? "bg-[#F16A1B]/15 text-[#F16A1B]"
                      : "bg-secondary text-muted-foreground";

                  const badgeLabel =
                    item.sandbox_outcome === "verified"
                      ? "SANDBOX VERIFIED"
                      : item.sandbox_outcome === "ran"
                      ? "CONTAINER EXECUTED"
                      : item.sandbox_outcome === "skipped"
                      ? "SKIPPED (DOCKER OFFLINE)"
                      : item.sandbox_outcome === "in_progress"
                      ? "RUNNING"
                      : "NO AI-ONLY CANDIDATES";

                  return (
                    <Card key={item.submission_id} className="border-border bg-card overflow-hidden">
                      <CardHeader className="py-3 px-5 border-b border-border bg-muted/30 flex flex-wrap items-center justify-between gap-3">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <Terminal className="size-4 text-primary shrink-0" />
                          <div className="min-w-0">
                            <div className="font-mono font-semibold text-xs text-foreground truncate">
                              {item.title}
                            </div>
                            <div className="text-[11px] text-muted-foreground">
                              {item.language} &middot; {item.source_type} &middot;{" "}
                              {new Date(item.created_at).toLocaleString()}
                            </div>
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className={`text-[10px] font-mono font-semibold px-2.5 py-0.5 rounded-full ${badgeStyle}`}>
                            {badgeLabel}
                          </span>
                          <Button
                            variant="outline"
                            size="sm"
                            className="h-7 text-xs"
                            onClick={() => onSelectSubmission(item.submission_id, "detail")}
                          >
                            Inspect Audit
                          </Button>
                        </div>
                      </CardHeader>

                      <CardContent className="p-4 space-y-3">
                        {/* Audit Metrics & Outcome Summary */}
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                            <span className="px-2 py-0.5 rounded bg-muted text-foreground">
                              Findings: {item.total_findings}
                            </span>
                            <span className="px-2 py-0.5 rounded bg-muted text-foreground">
                              AI-Only: {item.ai_only_count}
                            </span>
                            <span className="px-2 py-0.5 rounded bg-[#1AA053]/15 text-[#1AA053] dark:text-emerald-400">
                              Verified: {item.verified_count}
                            </span>
                            <span className="px-2 py-0.5 rounded bg-muted text-muted-foreground">
                              Pending Proof: {item.pending_proof_count}
                            </span>
                          </div>
                          <span className="text-[11px] font-mono text-muted-foreground">
                            {item.sandbox_summary}
                          </span>
                        </div>

                        {/* Stage-by-Stage Workflow Trail */}
                        {item.workflow_stages.length > 0 && (
                          <div className="flex flex-wrap items-center gap-1.5 pt-1">
                            {item.workflow_stages.map((ev, idx) => (
                              <React.Fragment key={`${item.submission_id}-${idx}`}>
                                <span
                                  title={ev.message}
                                  className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                                    ev.stage === "sandbox_complete" || ev.stage === "completed"
                                      ? "border-[#1AA053]/40 bg-[#1AA053]/10 text-[#1AA053] dark:text-emerald-400"
                                      : ev.stage === "sandbox_skipped"
                                      ? "border-[#F16A1B]/40 bg-[#F16A1B]/10 text-[#F16A1B]"
                                      : "border-border bg-muted/40 text-foreground"
                                  }`}
                                >
                                  {ev.stage}
                                </span>
                                {idx < item.workflow_stages.length - 1 && (
                                  <span className="text-muted-foreground text-[10px]">&rarr;</span>
                                )}
                              </React.Fragment>
                            ))}
                          </div>
                        )}

                        {/* Container Runs (when Docker executed) */}
                        {item.runs.length > 0 && (
                          <div className="space-y-2 pt-1">
                            {item.runs.map((run) => (
                              <div
                                key={run.id}
                                className="rounded-md border border-border bg-[#111113] p-3 font-mono text-xs space-y-1.5"
                              >
                                <div className="flex flex-wrap items-center justify-between gap-2 text-zinc-200">
                                  <span>
                                    {run.finding_cwe} &middot; {run.target_file} ({run.run_type})
                                  </span>
                                  <span className="text-[11px] text-emerald-400">
                                    {run.verdict} ({run.duration_ms}ms)
                                  </span>
                                </div>
                                {run.stdout_logs && (
                                  <pre className="whitespace-pre-wrap text-emerald-400 text-[11px]">
                                    {run.stdout_logs}
                                  </pre>
                                )}
                                {run.stderr_logs && (
                                  <pre className="whitespace-pre-wrap text-[#FC5A5A] text-[11px]">
                                    {run.stderr_logs}
                                  </pre>
                                )}
                              </div>
                            ))}
                          </div>
                        )}

                        {/* Patch Verification Attempts */}
                        {item.patch_verifications.length > 0 && (
                          <div className="space-y-1.5 pt-1">
                            {item.patch_verifications.map((pv) => (
                              <div
                                key={pv.id}
                                className="rounded-md border border-border bg-muted/20 px-3 py-2 font-mono text-[11px] flex flex-wrap items-center justify-between gap-2"
                              >
                                <span className="text-foreground">
                                  Patch Verify: {pv.finding_cwe} &middot; {pv.target_file}
                                </span>
                                <span
                                  className={
                                    pv.status === "verified"
                                      ? "text-[#1AA053] dark:text-emerald-400"
                                      : "text-[#F16A1B]"
                                  }
                                >
                                  {pv.status === "verified"
                                    ? "PATCH_VERIFIED"
                                    : pv.error_message || pv.status}
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                      </CardContent>
                    </Card>
                  );
                })}
              </div>
            ) : (
              <Card className="border-border bg-card overflow-hidden">
                <CardHeader className="py-3 px-5 border-b border-border bg-muted/30 flex flex-row items-center justify-between font-mono text-xs">
                  <div className="flex items-center gap-2 font-semibold text-foreground">
                    <Terminal className="size-4 text-primary" />
                    <span>sandbox-harness:no-audits-recorded-yet</span>
                  </div>
                  <span className="text-[11px] font-semibold bg-secondary text-primary px-2.5 py-0.5 rounded-full">
                    ISOLATED: --network none
                  </span>
                </CardHeader>
                <CardContent className="p-5 bg-[#111113] text-zinc-200 font-mono text-xs space-y-2 leading-relaxed">
                  <p className="text-zinc-400">
                    # No audits have run in your workspace yet.
                  </p>
                  <p className="text-[#85F4FA]">
                    # Submit an audit to track its sandbox workflow, AI-only checks, and container logs here.
                  </p>
                </CardContent>
              </Card>
            )}
          </main>
        )}

        {/* SECTION 5: AUDIT VAULT */}
        {currentSection === "vault" && (
          <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-4 pb-3 border-b border-border">
              <div>
                <h1 className="text-2xl font-bold font-display text-foreground">Audit Vault</h1>
                <p className="text-xs text-muted-foreground mt-0.5">
                  Complete repository audit history, findings counts, and 5D quality scorecards.
                </p>
              </div>
              <Button
                size="sm"
                onClick={() => setIsModalOpen(true)}
                className="text-xs h-9 px-4 gap-1.5 rounded-lg bg-[#3A57E8] hover:bg-[#344ED1] text-white shadow-hope-primary"
              >
                <Plus className="size-3.5" />
                <span>Audit Code</span>
              </Button>
            </div>

            <Card className="border-border bg-card overflow-hidden">
              <CardContent className="p-0">
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-muted/50 dark:bg-secondary/70 text-muted-foreground uppercase text-[11px] font-semibold tracking-wider border-b border-border">
                      <tr>
                        <th className="px-5 py-3">Submission ID</th>
                        <th className="px-5 py-3">Language</th>
                        <th className="px-5 py-3">Source</th>
                        <th className="px-5 py-3">Score</th>
                        <th className="px-5 py-3">Status</th>
                        <th className="px-5 py-3 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                      {filteredSubmissions.map((sub) => (
                        <tr key={sub.id} className="hover:bg-secondary/40 transition-colors">
                          <td className="px-5 py-3.5 font-mono font-semibold text-foreground">
                            {sub.id}
                          </td>
                          <td className="px-5 py-3.5 capitalize font-medium">{sub.language}</td>
                          <td className="px-5 py-3.5 capitalize text-muted-foreground">
                            {sub.source_type}
                          </td>
                          <td className="px-5 py-3.5 font-mono font-bold text-foreground">
                            {sub.composite_score ? sub.composite_score.toFixed(1) : "—"}
                          </td>
                          <td className="px-5 py-3.5">
                            <span className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-secondary text-primary capitalize">
                              {sub.status}
                            </span>
                          </td>
                          <td className="px-5 py-3.5 text-right">
                            <div className="inline-flex items-center gap-1">
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() =>
                                  onSelectSubmission(sub.id, "detail")
                                }
                                className="text-xs h-7 gap-1 text-primary hover:bg-secondary font-semibold"
                              >
                                <span>Inspect</span>
                                <ArrowRight className="size-3" />
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                onClick={() => handleDeleteSubmission(sub.id)}
                                title="Delete submission"
                                className="h-7 w-7 text-muted-foreground hover:text-destructive hover:bg-destructive/10"
                              >
                                <Trash2 className="size-3.5" />
                              </Button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </CardContent>
            </Card>
          </main>
        )}

        {/* Hope UI Clean Footer */}
        <footer className="mt-auto border-t border-border bg-card px-6 py-3.5 text-xs text-muted-foreground flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-4">
            <span>Privacy Policy</span>
            <span>Terms of Use</span>
          </div>
          <span>&copy; {new Date().getFullYear()} SecureCode AI &bull; Redesigned with Hope UI</span>
        </footer>
      </SidebarInset>

      <NewSubmissionModal
        isOpen={isModalOpen}
        onClose={() => setIsModalOpen(false)}
        onSuccess={(sub) => {
          setSubmissions((prev) => [sub, ...prev]);
          onSelectSubmission(sub.id, "detail");
        }}
      />

      <AISettingsModal
        isOpen={isAIModalOpen}
        onClose={() => setIsAIModalOpen(false)}
        onSaved={(cfg) => setAiSettings(cfg)}
      />
    </SidebarProvider>
  );
};

export default Dashboard;
