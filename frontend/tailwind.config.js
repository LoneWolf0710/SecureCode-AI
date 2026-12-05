/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        border: "hsl(var(--border))",
        input: "hsl(var(--input))",
        ring: "hsl(var(--ring))",
        background: "hsl(var(--background))",
        foreground: "hsl(var(--foreground))",
        primary: {
          DEFAULT: "hsl(var(--primary))",
          foreground: "hsl(var(--primary-foreground))",
        },
        secondary: {
          DEFAULT: "hsl(var(--secondary))",
          foreground: "hsl(var(--secondary-foreground))",
        },
        destructive: {
          DEFAULT: "hsl(var(--destructive))",
          foreground: "hsl(var(--destructive-foreground))",
        },
        muted: {
          DEFAULT: "hsl(var(--muted))",
          foreground: "hsl(var(--muted-foreground))",
        },
        accent: {
          DEFAULT: "hsl(var(--accent))",
          foreground: "hsl(var(--accent-foreground))",
        },
        popover: {
          DEFAULT: "hsl(var(--popover))",
          foreground: "hsl(var(--popover-foreground))",
        },
        card: {
          DEFAULT: "hsl(var(--card))",
          foreground: "hsl(var(--card-foreground))",
        },
        sidebar: {
          DEFAULT: "hsl(var(--sidebar))",
          foreground: "hsl(var(--sidebar-foreground))",
          primary: "hsl(var(--sidebar-primary))",
          "primary-foreground": "hsl(var(--sidebar-primary-foreground))",
          accent: "hsl(var(--sidebar-accent))",
          "accent-foreground": "hsl(var(--sidebar-accent-foreground))",
          border: "hsl(var(--sidebar-border))",
          ring: "hsl(var(--sidebar-ring))",
        },
        hope: {
          blue: "#3A57E8",
          "blue-hover": "#344ED1",
          "blue-bright": "#3B8AFF",
          "blue-deep": "#0047B2",
          "blue-soft": "#EBEEFD",
          cyan: "#08B1BA",
          "cyan-light": "#85F4FA",
          success: "#1AA053",
          warning: "#F16A1B",
          danger: "#C03221",
          "danger-bright": "#FC5A5A",
          dark: "#121212",
          "dark-card": "#1C1C1C",
          heading: "#232D42",
          muted: "#A1A1AA",
        },
      },
      borderRadius: {
        lg: "var(--radius)",
        md: "calc(var(--radius) - 2px)",
        sm: "calc(var(--radius) - 4px)",
      },
      fontFamily: {
        display: ["DM Sans", "Inter", "-apple-system", "BlinkMacSystemFont", "sans-serif"],
        sans: ["Inter", "DM Sans", "-apple-system", "BlinkMacSystemFont", "sans-serif"],
        mono: ["JetBrains Mono", "Consolas", "monospace"],
      },
      boxShadow: {
        "hope-card": "0 10px 30px rgba(17, 38, 146, 0.05)",
        "hope-dark": "0 10px 30px rgba(0, 0, 0, 0.30)",
        "hope-primary": "0 4px 12px rgba(58, 87, 232, 0.30)",
        "hope-sidebar": "8px 0 32px rgba(17, 38, 146, 0.05)",
      },
    },
  },
  plugins: [],
};
