import React, { useState, useEffect } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { AppLockStatus, User } from "./types";
import { api, apiUrl, getApiBase } from "./api/client";
import { Navbar } from "./components/Navbar";
import { Dashboard } from "./pages/Dashboard";
import { SubmissionDetail } from "./pages/SubmissionDetail";
import { AssessmentReport } from "./pages/AssessmentReport";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { HopeLogoMark } from "./components/HopeBrand";
import { AppLockScreen } from "./components/AppLockScreen";
import { AppLockModal } from "./components/AppLockModal";
import { WelcomeIntro } from "./components/WelcomeIntro";

const LOCK_SETUP_DONE_KEY = "securecode_lock_setup_done";

function parseHash(hashString: string) {
  const clean = hashString.replace(/^#\/?/, "");
  if (!clean || clean === "/") {
    return { path: "/", subId: null };
  }
  const parts = clean.split("/").filter(Boolean);
  if (parts[0] === "submissions" && parts[1]) {
    const isAssessment = parts[2] === "assessment";
    return {
      path: isAssessment ? `/submissions/${parts[1]}/assessment` : `/submissions/${parts[1]}`,
      subId: parts[1],
    };
  }
  return { path: `/${clean}`, subId: null };
}

export const App: React.FC = () => {
  const [user, setUser] = useState<User | null>(api.auth.getStoredUser());
  const [backendReady, setBackendReady] = useState<boolean>(() => !getApiBase());
  const [lockStatus, setLockStatus] = useState<AppLockStatus>({
    enabled: false,
    lock_on_startup: true,
    locked: false,
  });
  const [lockChecked, setLockChecked] = useState(false);
  // Always show the Framer Motion introduction first on every cold app launch
  const [showLaunchIntro, setShowLaunchIntro] = useState(true);
  const [lockSetupDone, setLockSetupDone] = useState<boolean>(
    () => localStorage.getItem(LOCK_SETUP_DONE_KEY) === "1"
  );
  const [isLockModalOpen, setIsLockModalOpen] = useState(false);

  const initial = parseHash(window.location.hash);
  const [currentPath, setCurrentPath] = useState<string>(initial.path);
  const [selectedSubmissionId, setSelectedSubmissionId] = useState<string | null>(initial.subId);

  useEffect(() => {
    if (!getApiBase()) return;
    let cancelled = false;
    const pollHealth = async () => {
      for (let i = 0; i < 40; i++) {
        if (cancelled) return;
        try {
          const res = await fetch(apiUrl("/api/health"));
          if (res.ok) {
            if (!cancelled) setBackendReady(true);
            return;
          }
        } catch {
          // Local desktop backend still starting up
        }
        await new Promise((r) => setTimeout(r, 350));
      }
      if (!cancelled) setBackendReady(true);
    };
    pollHealth();
    return () => {
      cancelled = true;
    };
  }, []);

  // Check App Lock status once backend is ready
  useEffect(() => {
    if (!backendReady) return;
    let cancelled = false;
    api.lock
      .getStatus()
      .then((status) => {
        if (!cancelled) setLockStatus(status);
      })
      .catch(() => {})
      .finally(() => {
        if (!cancelled) setLockChecked(true);
      });
    return () => {
      cancelled = true;
    };
  }, [backendReady]);

  // Listen to browser hash changes
  useEffect(() => {
    const onHashChange = () => {
      const route = parseHash(window.location.hash);
      setCurrentPath(route.path);
      setSelectedSubmissionId(route.subId);
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  // Gracefully recover expired session silently (when unlocked) & handle lock events
  useEffect(() => {
    const handleUnauthorized = () => {
      api.auth
        .ensureLocalSession()
        .then((session) => setUser(session.user))
        .catch(() => {});
    };
    const handleLocked = () => {
      setShowLaunchIntro(false);
      setLockStatus((prev) => ({ ...prev, enabled: true, locked: true }));
    };
    window.addEventListener("auth:unauthorized", handleUnauthorized);
    window.addEventListener("app:locked", handleLocked);
    return () => {
      window.removeEventListener("auth:unauthorized", handleUnauthorized);
      window.removeEventListener("app:locked", handleLocked);
    };
  }, []);

  // Ensure local workspace user is hydrated once unlocked & intro finished
  useEffect(() => {
    if (!backendReady || !lockChecked || showLaunchIntro || lockStatus.locked || user) {
      return;
    }
    let cancelled = false;
    api.auth
      .ensureLocalSession()
      .then((s) => {
        if (!cancelled) setUser(s.user);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [backendReady, lockChecked, showLaunchIntro, lockStatus.locked, user]);

  const navigateTo = (path: string) => {
    window.location.hash = path;
    const route = parseHash(path);
    setCurrentPath(route.path);
    setSelectedSubmissionId(route.subId);
  };

  const handleLockAction = async () => {
    if (!lockStatus.enabled) {
      setIsLockModalOpen(true);
      return;
    }
    try {
      const next = await api.lock.lock();
      setShowLaunchIntro(false);
      setLockStatus(next);
    } catch {
      setIsLockModalOpen(true);
    }
  };

  const handleSelectSubmission = (id: string, view: "detail" | "assessment") => {
    const target = view === "assessment" ? `/submissions/${id}/assessment` : `/submissions/${id}`;
    navigateTo(target);
  };

  // Wait for bundled desktop backend & initial lock check
  if (!backendReady || !lockChecked) {
    return (
      <div className="min-h-screen bg-background text-foreground flex flex-col items-center justify-center gap-4 p-6">
        <div className="w-14 h-14 rounded-2xl bg-secondary flex items-center justify-center shadow-hope-primary">
          <HopeLogoMark className="w-8 h-8" />
        </div>
        <div className="text-center space-y-1">
          <h1 className="text-lg font-bold font-display">Starting SecureCode AI</h1>
          <p className="text-xs text-muted-foreground font-mono">
            Initializing local offline security engine &amp; SQLite vault...
          </p>
        </div>
      </div>
    );
  }

  // 1. Always show the Framer Motion Introduction before Lock Screen & Home Page on launch
  if (showLaunchIntro) {
    return (
      <WelcomeIntro
        lockStatus={lockStatus}
        lockSetupDone={lockSetupDone}
        onProceedToLockScreen={() => setShowLaunchIntro(false)}
        onComplete={(sessionUser, nextLock) => {
          localStorage.setItem(LOCK_SETUP_DONE_KEY, "1");
          setLockSetupDone(true);
          setShowLaunchIntro(false);
          setUser(sessionUser);
          setLockStatus(nextLock);
          navigateTo("/");
        }}
      />
    );
  }

  // 2. Enforce App Lock screen before Dashboard when locked
  if (lockStatus.locked) {
    return (
      <AppLockScreen
        onUnlocked={(unlockedUser) => {
          localStorage.setItem(LOCK_SETUP_DONE_KEY, "1");
          setLockSetupDone(true);
          setLockStatus((prev) => ({ ...prev, locked: false }));
          if (unlockedUser) {
            setUser(unlockedUser);
          }
        }}
      />
    );
  }

  // Wait briefly if unlocked & user session is still hydrating
  if (!user) {
    return (
      <div className="min-h-screen bg-background text-foreground flex items-center justify-center p-6">
        <div className="text-xs font-mono text-muted-foreground">Opening workspace...</div>
      </div>
    );
  }

  const lockModal = (
    <AppLockModal
      isOpen={isLockModalOpen}
      onClose={() => setIsLockModalOpen(false)}
      status={lockStatus}
      onStatusChanged={(next) => setLockStatus(next)}
      onLockNow={handleLockAction}
    />
  );

  // 3. Primary workspace view: Command Center Dashboard
  if (currentPath === "/" || currentPath === "/app-1" || currentPath === "/demo") {
    return (
      <ErrorBoundary>
        <AnimatePresence mode="wait">
          <motion.div
            key="dashboard"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            transition={{ duration: 0.25 }}
            className="min-h-screen bg-background text-foreground antialiased selection:bg-primary/20 selection:text-foreground"
          >
            <Dashboard
              onSelectSubmission={handleSelectSubmission}
              user={user}
              appLockEnabled={lockStatus.enabled}
              onLockClick={handleLockAction}
              onOpenLockSettings={() => setIsLockModalOpen(true)}
            />
            {lockModal}
          </motion.div>
        </AnimatePresence>
      </ErrorBoundary>
    );
  }

  // Detail / Assessment views (sub-pages)
  return (
    <ErrorBoundary>
      <div className="min-h-screen bg-background text-foreground flex flex-col antialiased selection:bg-primary/20 selection:text-foreground">
        <Navbar
          user={user}
          currentPath={currentPath}
          onNavigate={navigateTo}
          appLockEnabled={lockStatus.enabled}
          onLockClick={handleLockAction}
          onOpenLockSettings={() => setIsLockModalOpen(true)}
        />

        <main className="flex-1 max-w-7xl w-full mx-auto p-4 sm:p-6">
          {currentPath.startsWith("/submissions/") && currentPath.endsWith("/assessment") && selectedSubmissionId && (
            <AssessmentReport
              submissionId={selectedSubmissionId}
              onNavigateToDetail={() => {
                navigateTo(`/submissions/${selectedSubmissionId}`);
              }}
            />
          )}

          {currentPath.startsWith("/submissions/") && !currentPath.endsWith("/assessment") && selectedSubmissionId && (
            <SubmissionDetail
              submissionId={selectedSubmissionId}
              onNavigateToAssessment={() => {
                navigateTo(`/submissions/${selectedSubmissionId}/assessment`);
              }}
            />
          )}
        </main>

        <footer className="border-t border-border bg-card py-4 px-6 text-xs text-muted-foreground flex flex-wrap items-center justify-between gap-2">
          <span>Privacy Policy &middot; Terms of Use</span>
          <span>SecureCode AI &middot; Offline Security &amp; Quality Console</span>
        </footer>
        {lockModal}
      </div>
    </ErrorBoundary>
  );
};

export default App;
