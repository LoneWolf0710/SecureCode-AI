import React from "react";
import { Moon, Sun } from "lucide-react";
import { useTheme } from "../lib/theme";

export const ThemeToggle: React.FC<{ className?: string }> = ({ className = "" }) => {
  const { theme, toggleTheme } = useTheme();

  return (
    <button
      type="button"
      onClick={toggleTheme}
      title={theme === "dark" ? "Switch to Hope UI Light Mode" : "Switch to Hope UI Dark Mode"}
      aria-label="Toggle light/dark mode"
      className={`inline-flex items-center gap-1.5 h-9 px-3 rounded-lg border border-border bg-secondary/70 hover:bg-secondary text-foreground text-xs font-medium transition-colors ${className}`}
    >
      {theme === "dark" ? (
        <>
          <Sun className="w-4 h-4 text-amber-400" />
          <span className="hidden sm:inline">Light</span>
        </>
      ) : (
        <>
          <Moon className="w-4 h-4 text-primary" />
          <span className="hidden sm:inline">Dark</span>
        </>
      )}
    </button>
  );
};

export default ThemeToggle;
