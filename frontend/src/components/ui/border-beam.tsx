import React from "react";
import { cn } from "@/lib/utils";

interface BorderBeamProps {
  className?: string;
  size?: number;
  duration?: number;
  borderWidth?: number;
  anchor?: number;
  colorFrom?: string;
  colorTo?: string;
  delay?: number;
}

export const BorderBeam: React.FC<BorderBeamProps> = ({
  className,
  duration = 8,
  borderWidth = 1.5,
  colorFrom = "#00F0FF",
  colorTo = "#00E599",
}) => {
  return (
    <div
      aria-hidden="true"
      className={cn(
        "pointer-events-none absolute -inset-[1px] rounded-[inherit] overflow-hidden",
        className
      )}
    >
      <div
        style={{
          animationDuration: `${duration}s`,
          background: `conic-gradient(from 0deg at 50% 50%, transparent 0deg, ${colorFrom} 60deg, ${colorTo} 120deg, transparent 180deg)`,
        }}
        className="absolute -inset-[200%] animate-[spin_6s_linear_infinite] will-change-transform opacity-60"
      />
      <div className="absolute inset-[1.5px] rounded-[inherit] bg-ink-card" />
    </div>
  );
};

export default BorderBeam;
