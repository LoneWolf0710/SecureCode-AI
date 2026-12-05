import React, { useEffect, useState } from "react";
import { ArrowLeft, Cpu, KeyRound, Lock } from "lucide-react";
import { api } from "../api/client";
import { AISettings, User } from "../types";
import { Button } from "@/components/ui/button";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { HopeLogoMark } from "./HopeBrand";
import { ThemeToggle } from "./ThemeToggle";
import { AISettingsModal } from "./AISettingsModal";

interface NavbarProps {
  user: User | null;
  currentPath: string;
  onNavigate: (path: string) => void;
  appLockEnabled?: boolean;
  onLockClick?: () => void;
  onOpenLockSettings?: () => void;
}

export const Navbar: React.FC<NavbarProps> = ({
  user,
  currentPath,
  onNavigate,
  appLockEnabled = false,
  onLockClick,
  onOpenLockSettings,
}) => {
  const [aiModalOpen, setAiModalOpen] = useState(false);
  const [aiSettings, setAiSettings] = useState<AISettings | null>(null);
  const isAssessment = currentPath.endsWith("/assessment");

  useEffect(() => {
    api.ai.getSettings().then(setAiSettings).catch(() => null);
  }, []);

  const aiLabel = (() => {
    const act = aiSettings?.active;
    if (!act?.available) return "AI Engine";
    const url = (act.base_url || "").toLowerCase();
    if (act.is_offline) {
      return `${act.provider === "lmstudio" ? "LM Studio" : act.provider === "local" ? "Local AI" : "Ollama"} Offline`;
    }
    if (url.includes("openrouter.ai")) return "OpenRouter Online";
    if (url.includes("groq.com")) return "Groq Online";
    if (url.includes("nvidia.com")) return "NVIDIA NIM Online";
    if (act.provider === "anthropic") return "Claude Online";
    return "OpenAI Online";
  })();

  return (
    <header className="sticky top-0 z-40 h-[72px] bg-card border-b border-border px-4 sm:px-6 flex items-center shadow-sm">
      <div className="max-w-7xl w-full mx-auto flex items-center justify-between gap-4">
        {/* Left: Hope UI Brand Logo & Back Nav */}
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => onNavigate("/")}
            className="flex items-center gap-2.5 text-left focus:outline-none group"
          >
            <div className="w-9 h-9 rounded-lg bg-secondary flex items-center justify-center shrink-0">
              <HopeLogoMark className="w-6 h-6" />
            </div>
            <div className="flex flex-col">
              <span className="font-bold text-base tracking-tight text-foreground font-display leading-none">
                SecureCode <span className="text-primary">AI</span>
              </span>
              <span className="text-[11px] text-muted-foreground mt-0.5">
                {isAssessment ? "5D Evaluation Report" : "Audit Investigation"}
              </span>
            </div>
          </button>

          {currentPath !== "/" && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => onNavigate("/")}
              className="text-xs h-8 gap-1.5 ml-2 border-border"
            >
              <ArrowLeft className="w-3.5 h-3.5 text-primary" />
              <span className="hidden sm:inline">Back to Dashboard</span>
            </Button>
          )}
        </div>

        {/* Center: Active Pipeline Pill */}
        <div className="hidden lg:flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-secondary border border-primary/15 text-xs text-primary font-medium">
          <span className="w-2 h-2 rounded-full bg-[#1AA053]" />
          <span>Dual-Engine Active: AST &bull; SAST &bull; AI &amp; 5D Scoring</span>
        </div>

        {/* Right: AI Engine, App Lock, Theme Toggle & Workspace Badge */}
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => setAiModalOpen(true)}
            className="h-8 px-2.5 gap-1.5 text-xs border-border"
            title={
              aiSettings?.active?.available
                ? `${aiLabel}: ${aiSettings.active.model}`
                : "AI Engine & Offline Models"
            }
          >
            {aiSettings?.active?.available ? (
              <span className="w-2 h-2 rounded-full bg-[#1AA053] shrink-0" />
            ) : (
              <Cpu className="w-3.5 h-3.5 text-primary" />
            )}
            <span className="hidden sm:inline">{aiLabel}</span>
          </Button>

          {onLockClick && (
            <Button
              variant="outline"
              size="sm"
              onClick={onLockClick}
              className="h-8 px-2.5 gap-1.5 text-xs border-border"
              title={appLockEnabled ? "Lock Application" : "Set App Lock Password"}
            >
              <Lock className={`w-3.5 h-3.5 ${appLockEnabled ? "text-[#1AA053]" : "text-primary"}`} />
              <span className="hidden sm:inline">{appLockEnabled ? "Lock" : "App Lock"}</span>
            </Button>
          )}

          {appLockEnabled && onOpenLockSettings && (
            <Button
              variant="ghost"
              size="icon"
              onClick={onOpenLockSettings}
              className="h-8 w-8 rounded-lg text-muted-foreground hover:text-foreground"
              title="App Lock Password Settings"
            >
              <KeyRound className="w-3.5 h-3.5" />
            </Button>
          )}

          <ThemeToggle />

          <div className="flex items-center gap-2 pl-2 border-l border-border">
            <Avatar className="size-8 ring-2 ring-primary/20">
              <AvatarFallback className="text-xs bg-primary text-white font-semibold">
                {user?.full_name?.slice(0, 2).toUpperCase() || "SC"}
              </AvatarFallback>
            </Avatar>
            <div className="hidden md:flex flex-col leading-tight">
              <span className="text-xs font-semibold text-foreground">
                {user?.full_name || "Security Workspace"}
              </span>
              <span className="text-[10px] text-muted-foreground">Local Console</span>
            </div>
          </div>
        </div>
      </div>
      <AISettingsModal
        isOpen={aiModalOpen}
        onClose={() => setAiModalOpen(false)}
        onSaved={(saved) => setAiSettings(saved)}
      />
    </header>
  );
};
