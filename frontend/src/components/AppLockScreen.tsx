import React, { useState } from "react";
import { motion } from "framer-motion";
import { Lock, AlertCircle, Loader2, ArrowRight, Shield } from "lucide-react";
import { api } from "../api/client";
import { User } from "../types";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { HopeConcentricCircles, HopeLogoMark } from "./HopeBrand";
import { ThemeToggle } from "./ThemeToggle";

interface AppLockScreenProps {
  onUnlocked: (user?: User) => void;
}

export const AppLockScreen: React.FC<AppLockScreenProps> = ({ onUnlocked }) => {
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password) {
      setError("Please enter your App Lock password.");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await api.lock.unlock(password);
      setPassword("");
      onUnlocked(res.user);
    } catch (err: any) {
      setError(err.message || "Incorrect password.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-background text-foreground flex items-center justify-center p-4 relative overflow-hidden">
      <div className="absolute inset-0 hope-header-gradient opacity-[0.08] pointer-events-none" />
      <div className="absolute top-5 right-5 z-20">
        <ThemeToggle />
      </div>

      <motion.div
        initial={{ opacity: 0, y: 16, scale: 0.97 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1] }}
        className="hope-card max-w-md w-full overflow-hidden shadow-2xl relative z-10"
      >
        <div className="px-6 py-6 hope-header-gradient text-white relative overflow-hidden">
          <HopeConcentricCircles className="absolute inset-0 w-full h-full opacity-50" />
          <div className="relative z-10 flex items-center gap-3">
            <motion.div
              initial={{ scale: 0.85 }}
              animate={{ scale: 1 }}
              transition={{ type: "spring", stiffness: 240, damping: 18 }}
              className="w-11 h-11 rounded-xl bg-white/15 backdrop-blur-sm flex items-center justify-center shrink-0"
            >
              <HopeLogoMark className="w-7 h-7" />
            </motion.div>
            <div>
              <div className="flex items-center gap-1.5 text-xs text-[#85F4FA] font-mono font-semibold uppercase tracking-wider">
                <Shield className="w-3.5 h-3.5" />
                <span>Protected Workspace</span>
              </div>
              <h1 className="text-xl font-bold font-display tracking-tight mt-0.5">
                SecureCode AI Locked
              </h1>
            </div>
          </div>
        </div>

        <form onSubmit={handleUnlock} className="p-6 space-y-4">
          <p className="text-xs text-muted-foreground leading-relaxed">
            Enter your App Lock password to access repositories, audit reports, and AI engine settings.
          </p>

          {error && (
            <motion.div
              initial={{ opacity: 0, y: -4 }}
              animate={{ opacity: 1, y: 0 }}
              className="p-3 rounded-lg bg-destructive/10 border border-destructive/25 text-destructive text-xs flex items-center gap-2 font-mono"
            >
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </motion.div>
          )}

          <div className="relative">
            <Lock className="w-4 h-4 text-muted-foreground absolute left-3 top-3" />
            <Input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter App Lock password..."
              autoFocus
              required
              className="pl-10 h-10 text-sm rounded-lg"
            />
          </div>

          <Button
            type="submit"
            disabled={loading}
            className="w-full h-10 text-sm font-semibold rounded-lg bg-[#3A57E8] hover:bg-[#344ED1] text-white shadow-hope-primary gap-2"
          >
            {loading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Verifying...</span>
              </>
            ) : (
              <>
                <span>Unlock Application</span>
                <ArrowRight className="w-4 h-4" />
              </>
            )}
          </Button>
        </form>
      </motion.div>
    </div>
  );
};

export default AppLockScreen;
