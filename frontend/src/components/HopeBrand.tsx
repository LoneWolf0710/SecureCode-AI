import React from "react";

/**
 * Geometric Hope UI crossed-pill brand emblem extracted from HopeUI.sketch.
 */
export const HopeLogoMark: React.FC<{ className?: string; monochrome?: boolean }> = ({
  className = "w-8 h-8",
  monochrome = false,
}) => (
  <svg
    viewBox="0 0 32 32"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-hidden="true"
  >
    <rect
      x="6.5"
      y="3.5"
      width="8"
      height="25"
      rx="4"
      transform="rotate(45 10.5 16)"
      fill={monochrome ? "currentColor" : "#3A57E8"}
    />
    <rect
      x="17.5"
      y="3.5"
      width="8"
      height="25"
      rx="4"
      transform="rotate(-45 21.5 16)"
      fill={monochrome ? "currentColor" : "#08B1BA"}
      fillOpacity={monochrome ? 0.7 : 0.92}
    />
  </svg>
);

/**
 * Hope UI signature concentric circular wave backdrop used in Hero & Login panels.
 */
export const HopeConcentricCircles: React.FC<{ className?: string }> = ({
  className = "",
}) => (
  <svg
    viewBox="0 0 900 450"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    preserveAspectRatio="xMidYMid slice"
    className={`pointer-events-none select-none ${className}`}
    aria-hidden="true"
  >
    <circle cx="660" cy="210" r="460" fill="white" fillOpacity="0.06" />
    <circle cx="660" cy="210" r="360" fill="white" fillOpacity="0.07" />
    <circle cx="660" cy="210" r="270" fill="white" fillOpacity="0.08" />
    <circle cx="660" cy="210" r="190" fill="white" fillOpacity="0.09" />
    <circle cx="660" cy="210" r="115" fill="white" fillOpacity="0.11" />
  </svg>
);
