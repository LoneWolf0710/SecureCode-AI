import React, { useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  ShieldCheck,
  Cpu,
  Radar,
  Lock,
  ArrowRight,
  KeyRound,
  AlertCircle,
  Loader2,
  Sparkles,
  CheckCircle2,
} from "lucide-react";
import { api } from "../api/client";
import { AppLockStatus, User } from "../types";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { HopeConcentricCircles, HopeLogoMark } from "./HopeBrand";
import { ThemeToggle } from "./ThemeToggle";

interface WelcomeIntroProps {
  lockStatus: AppLockStatus;
  lockSetupDone: boolean;
  onProceedToLockScreen: () => void;
  onComplete: (user: User, lockStatus: AppLockStatus) => void;
}

const FEATURES = [
  {
    icon: ShieldCheck,
    title: "100% Offline Static Analysis",
    desc: "Bandit, Semgrep offline rules, ESLint, Radon, and multi-file Code Explorer run locally with zero cloud dependency.",
  },
  {
    icon: Cpu,
    title: "Local Ollama / LM Studio & Cloud AI",
    desc: "Auto-detect offline models on your PC or connect OpenRouter, OpenAI, NVIDIA NIM, or Anthropic Claude in one click.",
  },
  {
    icon: Radar,
    title: "AST Remediation & 5D Scorecard",
    desc: "Batch-fix safe vulnerabilities across files and measure Security, Maintainability, Efficiency, Architecture & Edge-Cases.",
  },
];

export const WelcomeIntro: React.FC<WelcomeIntroProps> = ({
  lockStatus,
  lockSetupDone,
  onProceedToLockScreen,
  onComplete,
}) => {
  const [step, setStep] = useState<"intro" | "lock">("intro");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [lockOnStartup, setLockOnStartup] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const needsLockSetup = !lockStatus.enabled && !lockSetupDone;

  const handleContinueFromIntro = async () => {
    if (lockStatus.locked) {
      onProceedToLockScreen();
      return;
    }
    if (needsLockSetup) {
      setStep("lock");
      return;
    }
    await handleEnterWithoutNewLock();
  };

  const handleEnableLockAndStart = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (password.length < 4) {
      setError("Password must be at least 4 characters.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setLoading(true);
    try {
      const session = await api.auth.ensureLocalSession();
      const nextLock = await api.lock.setup({
        enabled: true,
        password,
        lock_on_startup: lockOnStartup,
      });
      onComplete(session.user, nextLock);
    } catch (err: any) {
      setError(err.message || "Unable to configure App Lock.");
    } finally {
      setLoading(false);
    }
  };

  const handleEnterWithoutNewLock = async () => {
    setError(null);
    setLoading(true);
    try {
      const session = await api.auth.ensureLocalSession();
      onComplete(session.user, lockStatus);
    } catch (err: any) {
      setError(err.message || "Unable to initialize local workspace.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-background text-foreground flex items-center justify-center p-4 sm:p-6 relative overflow-hidden">
      {/* Subtle Ambient Background */}
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 0.12 }}
        transition={{ duration: 0.8 }}
        className="absolute inset-0 hope-header-gradient pointer-events-none"
      />
      <div className="absolute top-5 right-5 z-20">
        <ThemeToggle />
      </div>

      <motion.div
        initial={{ opacity: 0, y: 18, scale: 0.98 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        transition={{ duration: 0.45, ease: [0.22, 1, 0.36, 1] }}
        className="hope-card max-w-2xl w-full overflow-hidden shadow-2xl relative z-10"
      >
        {/* Animated Hope UI Gradient Banner */}
        <div className="px-6 py-6 hope-header-gradient text-white relative overflow-hidden">
          <HopeConcentricCircles className="absolute inset-0 w-full h-full opacity-55" />
          <div className="relative z-10 flex items-center justify-between gap-4">
            <div className="flex items-center gap-3.5">
              <motion.div
                initial={{ rotate: -12, scale: 0.8 }}
                animate={{ rotate: 0, scale: 1 }}
                transition={{ type: "spring", stiffness: 220, damping: 16 }}
                className="w-12 h-12 rounded-2xl bg-white/15 backdrop-blur-sm flex items-center justify-center shrink-0 shadow-lg"
              >
                <HopeLogoMark className="w-7 h-7" />
              </motion.div>
              <div>
                <div className="inline-flex items-center gap-1.5 text-[11px] font-mono text-[#85F4FA] uppercase tracking-wider font-semibold">
                  <Sparkles className="w-3 h-3" />
                  <span>Windows Offline Security Edition</span>
                </div>
                <h1 className="text-xl sm:text-2xl font-bold font-display tracking-tight mt-0.5">
                  Welcome to SecureCode AI
                </h1>
              </div>
            </div>

            {/* Step Indicator */}
            <div className="hidden sm:flex items-center gap-2 text-xs font-mono">
              <span
                className={`px-2.5 py-1 rounded-full ${
                  step === "intro" ? "bg-white text-[#3A57E8] font-bold" : "bg-white/20 text-white"
                }`}
              >
                1. Intro
              </span>
              {(needsLockSetup || lockStatus.locked) && (
                <span
                  className={`px-2.5 py-1 rounded-full ${
                    step === "lock" ? "bg-white text-[#3A57E8] font-bold" : "bg-white/20 text-white"
                  }`}
                >
                  2. {lockStatus.locked ? "Unlock" : "App Lock"}
                </span>
              )}
            </div>
          </div>
        </div>

        <div className="p-6 sm:p-7">
          <AnimatePresence mode="wait">
            {step === "intro" ? (
              <motion.div
                key="step-intro"
                initial={{ opacity: 0, x: -16 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, x: -24 }}
                transition={{ duration: 0.28 }}
                className="space-y-5"
              >
                <div className="space-y-1.5">
                  <h2 className="text-lg font-bold font-display text-foreground">
                    Autonomous Security Auditing &amp; Code Remediation
                  </h2>
                  <p className="text-xs sm:text-sm text-muted-foreground leading-relaxed">
                    Scan local project folders, ZIP archives, or snippets completely offline — with
                    unified Code Explorer, batch AST patching, and 5D quality scoring.
                  </p>
                </div>

                <div className="grid gap-3">
                  {FEATURES.map((feat, idx) => (
                    <motion.div
                      key={feat.title}
                      initial={{ opacity: 0, y: 12 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ delay: 0.1 + idx * 0.09, duration: 0.3 }}
                      className="flex items-start gap-3.5 p-3.5 rounded-xl border border-border bg-muted/20"
                    >
                      <div className="w-9 h-9 rounded-lg bg-secondary flex items-center justify-center shrink-0">
                        <feat.icon className="w-4 h-4 text-primary" />
                      </div>
                      <div>
                        <h3 className="text-xs sm:text-sm font-semibold text-foreground">
                          {feat.title}
                        </h3>
                        <p className="text-xs text-muted-foreground mt-0.5 leading-relaxed">
                          {feat.desc}
                        </p>
                      </div>
                    </motion.div>
                  ))}
                </div>

                {error && (
                  <div className="p-3 rounded-lg bg-destructive/10 border border-destructive/25 text-destructive text-xs flex items-center gap-2">
                    <AlertCircle className="w-4 h-4 shrink-0" />
                    <span>{error}</span>
                  </div>
                )}

                <div className="pt-2 flex items-center justify-between gap-3">
                  {needsLockSetup ? (
                    <button
                      type="button"
                      onClick={handleEnterWithoutNewLock}
                      disabled={loading}
                      className="text-xs text-muted-foreground hover:text-foreground transition-colors"
                    >
                      Skip setup &amp; open workspace
                    </button>
                  ) : (
                    <span className="text-xs text-muted-foreground font-mono">
                      {lockStatus.locked ? "App Lock active" : "Offline workspace ready"}
                    </span>
                  )}

                  <Button
                    type="button"
                    onClick={handleContinueFromIntro}
                    disabled={loading}
                    className="h-10 px-5 text-xs sm:text-sm font-semibold rounded-lg bg-[#3A57E8] hover:bg-[#344ED1] text-white shadow-hope-primary gap-2"
                  >
                    {loading ? (
                      <>
                        <Loader2 className="w-4 h-4 animate-spin" />
                        <span>Opening...</span>
                      </>
                    ) : (
                      <>
                        <span>
                          {lockStatus.locked
                            ? "Continue to Lock Screen"
                            : needsLockSetup
                            ? "Continue to App Lock Setup"
                            : "Enter Workspace"}
                        </span>
                        <ArrowRight className="w-4 h-4" />
                      </>
                    )}
                  </Button>
                </div>
              </motion.div>
            ) : (
              <motion.div
                key="step-lock"
                initial={{ opacity: 0, x: 24 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, x: 24 }}
                transition={{ duration: 0.28 }}
                className="space-y-5"
              >
                <div className="flex items-start gap-3">
                  <div className="w-10 h-10 rounded-xl bg-secondary flex items-center justify-center shrink-0">
                    <KeyRound className="w-5 h-5 text-primary" />
                  </div>
                  <div>
                    <h2 className="text-lg font-bold font-display text-foreground">
                      Secure Your App with App Lock
                    </h2>
                    <p className="text-xs text-muted-foreground mt-0.5 leading-relaxed">
                      Set a local password so only you can open SecureCode AI and view scanned
                      repositories or API keys.
                    </p>
                  </div>
                </div>

                {lockStatus.enabled && (
                  <div className="p-3 rounded-lg bg-[#1AA053]/10 border border-[#1AA053]/30 text-[#1AA053] dark:text-emerald-400 text-xs flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>App Lock is already configured on this machine.</span>
                  </div>
                )}

                {error && (
                  <div className="p-3 rounded-lg bg-destructive/10 border border-destructive/25 text-destructive text-xs flex items-center gap-2 font-mono">
                    <AlertCircle className="w-4 h-4 shrink-0" />
                    <span>{error}</span>
                  </div>
                )}

                <form onSubmit={handleEnableLockAndStart} className="space-y-4">
                  <div className="grid sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-muted-foreground mb-1">
                        Create App Lock Password
                      </label>
                      <div className="relative">
                        <Lock className="w-4 h-4 text-muted-foreground absolute left-3 top-2.5" />
                        <Input
                          type="password"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          placeholder="Min 4 characters"
                          autoFocus
                          className="pl-9 h-9 text-xs font-mono"
                        />
                      </div>
                    </div>

                    <div>
                      <label className="block text-xs font-medium text-muted-foreground mb-1">
                        Confirm Password
                      </label>
                      <div className="relative">
                        <Lock className="w-4 h-4 text-muted-foreground absolute left-3 top-2.5" />
                        <Input
                          type="password"
                          value={confirmPassword}
                          onChange={(e) => setConfirmPassword(e.target.value)}
                          placeholder="Re-enter password"
                          className="pl-9 h-9 text-xs font-mono"
                        />
                      </div>
                    </div>
                  </div>

                  <label className="flex items-center gap-2 text-xs text-foreground cursor-pointer">
                    <input
                      type="checkbox"
                      checked={lockOnStartup}
                      onChange={(e) => setLockOnStartup(e.target.checked)}
                      className="rounded border-border"
                    />
                    <span>Require this password automatically every time SecureCode AI opens</span>
                  </label>

                  <div className="pt-2 border-t border-border flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-3">
                      <button
                        type="button"
                        onClick={() => setStep("intro")}
                        className="text-xs text-muted-foreground hover:text-foreground"
                      >
                        &larr; Back
                      </button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={handleEnterWithoutNewLock}
                        disabled={loading}
                        className="h-9 text-xs"
                      >
                        Skip for Now
                      </Button>
                    </div>

                    <Button
                      type="submit"
                      disabled={loading}
                      className="h-9 px-5 text-xs font-semibold rounded-lg bg-[#3A57E8] hover:bg-[#344ED1] text-white shadow-hope-primary gap-2"
                    >
                      {loading ? (
                        <>
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          <span>Starting...</span>
                        </>
                      ) : (
                        <>
                          <span>Set App Lock &amp; Launch</span>
                          <ArrowRight className="w-3.5 h-3.5" />
                        </>
                      )}
                    </Button>
                  </div>
                </form>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      </motion.div>
    </div>
  );
};

export default WelcomeIntro;
