import React, { useEffect, useState } from "react";
import { X, Lock, ShieldCheck, AlertCircle, CheckCircle2, Unlock, KeyRound } from "lucide-react";
import { api } from "../api/client";
import { AppLockStatus } from "../types";
import { Button } from "@/components/ui/button";

interface AppLockModalProps {
  isOpen: boolean;
  onClose: () => void;
  status: AppLockStatus;
  onStatusChanged: (next: AppLockStatus) => void;
  onLockNow: () => void;
}

export const AppLockModal: React.FC<AppLockModalProps> = ({
  isOpen,
  onClose,
  status,
  onStatusChanged,
  onLockNow,
}) => {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [lockOnStartup, setLockOnStartup] = useState(status.lock_on_startup);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (isOpen) {
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setLockOnStartup(status.lock_on_startup);
      setError(null);
      setNotice(null);
    }
  }, [isOpen, status.lock_on_startup]);

  if (!isOpen) return null;

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    if (newPassword || !status.enabled) {
      if (newPassword.length < 4) {
        setError("Password must be at least 4 characters.");
        return;
      }
      if (newPassword !== confirmPassword) {
        setError("New passwords do not match.");
        return;
      }
    }

    if (status.enabled && !currentPassword) {
      setError("Enter your current password to update App Lock settings.");
      return;
    }

    setSaving(true);
    try {
      const updated = await api.lock.setup({
        enabled: true,
        password: newPassword || undefined,
        current_password: currentPassword || undefined,
        lock_on_startup: lockOnStartup,
      });
      onStatusChanged(updated);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setNotice(status.enabled ? "App Lock settings updated." : "App Lock enabled.");
    } catch (err: any) {
      setError(err.message || "Failed to update App Lock.");
    } finally {
      setSaving(false);
    }
  };

  const handleDisable = async () => {
    setError(null);
    setNotice(null);
    if (!currentPassword) {
      setError("Enter your current password to disable App Lock.");
      return;
    }
    setSaving(true);
    try {
      const updated = await api.lock.setup({
        enabled: false,
        current_password: currentPassword,
      });
      onStatusChanged(updated);
      setCurrentPassword("");
      setNotice("App Lock disabled.");
    } catch (err: any) {
      setError(err.message || "Incorrect current password.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm">
      <div className="hope-card max-w-md w-full overflow-hidden shadow-2xl">
        <div className="px-5 py-4 hope-header-gradient text-white flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-white/15 flex items-center justify-center">
              <KeyRound className="w-4 h-4 text-[#85F4FA]" />
            </div>
            <div>
              <h3 className="font-bold font-display text-sm">App Lock &amp; Privacy</h3>
              <p className="text-[11px] text-white/80">
                Protect SecureCode AI with a local password lock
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

        <form onSubmit={handleSave} className="p-5 space-y-4">
          <div className="flex items-center justify-between p-3 rounded-xl border border-border bg-muted/20">
            <div className="flex items-center gap-2.5">
              {status.enabled ? (
                <ShieldCheck className="w-4 h-4 text-[#1AA053]" />
              ) : (
                <Unlock className="w-4 h-4 text-muted-foreground" />
              )}
              <div>
                <div className="text-xs font-semibold text-foreground">
                  {status.enabled ? "App Lock Active" : "App Lock Not Set"}
                </div>
                <div className="text-[11px] text-muted-foreground">
                  {status.enabled
                    ? status.lock_on_startup
                      ? "Requires password when app starts"
                      : "Manual lock button enabled"
                    : "Set a password to lock access"}
                </div>
              </div>
            </div>
            {status.enabled && (
              <Button
                type="button"
                size="sm"
                onClick={() => {
                  onClose();
                  onLockNow();
                }}
                className="h-8 text-xs gap-1.5 bg-[#3A57E8] hover:bg-[#344ED1] text-white"
              >
                <Lock className="w-3.5 h-3.5" />
                <span>Lock Now</span>
              </Button>
            )}
          </div>

          {error && (
            <div className="p-3 rounded-lg bg-destructive/10 border border-destructive/25 text-destructive text-xs flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {notice && (
            <div className="p-3 rounded-lg bg-[#1AA053]/10 border border-[#1AA053]/30 text-[#1AA053] dark:text-emerald-400 text-xs flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{notice}</span>
            </div>
          )}

          {status.enabled && (
            <div>
              <label className="block text-xs font-medium text-muted-foreground mb-1">
                Current Password
              </label>
              <input
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                placeholder="Required to change or disable"
                className="w-full bg-background border border-border rounded-lg px-3 py-2 text-xs font-mono"
              />
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              {status.enabled ? "New Password (optional)" : "Create App Lock Password"}
            </label>
            <input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="Minimum 4 characters"
              className="w-full bg-background border border-border rounded-lg px-3 py-2 text-xs font-mono"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">
              Confirm Password
            </label>
            <input
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="Re-enter password"
              className="w-full bg-background border border-border rounded-lg px-3 py-2 text-xs font-mono"
            />
          </div>

          <label className="flex items-center gap-2 text-xs text-foreground cursor-pointer">
            <input
              type="checkbox"
              checked={lockOnStartup}
              onChange={(e) => setLockOnStartup(e.target.checked)}
              className="rounded border-border"
            />
            <span>Require password automatically every time app opens</span>
          </label>

          <div className="pt-3 border-t border-border flex items-center justify-between gap-2">
            {status.enabled ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleDisable}
                disabled={saving}
                className="text-xs h-9 text-destructive border-destructive/30 hover:bg-destructive/10"
              >
                Disable Lock
              </Button>
            ) : (
              <div />
            )}

            <div className="flex items-center gap-2">
              <Button type="button" variant="outline" size="sm" onClick={onClose} className="text-xs h-9">
                Close
              </Button>
              <Button
                type="submit"
                size="sm"
                disabled={saving}
                className="text-xs h-9 px-4 bg-[#3A57E8] hover:bg-[#344ED1] text-white shadow-hope-primary"
              >
                {saving ? "Saving..." : status.enabled ? "Update Lock" : "Enable App Lock"}
              </Button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
};

export default AppLockModal;
