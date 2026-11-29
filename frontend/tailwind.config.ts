import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        border: "hsl(214 24% 88%)",
        background: "hsl(210 28% 97%)",
        foreground: "hsl(222 35% 14%)",
        card: "hsl(0 0% 100%)",
        primary: { DEFAULT: "hsl(191 78% 32%)", foreground: "hsl(0 0% 100%)" },
        destructive: { DEFAULT: "hsl(0 72% 46%)", foreground: "hsl(0 0% 100%)" },
        muted: { DEFAULT: "hsl(210 22% 93%)", foreground: "hsl(215 16% 40%)" },
        accent: { DEFAULT: "hsl(191 35% 94%)", foreground: "hsl(191 70% 22%)" },
      },
      fontFamily: {
        sans: ["var(--font-sans)", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["var(--font-mono)", "ui-monospace", "monospace"],
      },
      borderRadius: {
        lg: "0.875rem",
        md: "0.625rem",
        sm: "0.375rem",
      },
      boxShadow: {
        soft: "0 1px 2px rgba(15, 23, 42, 0.04), 0 8px 24px rgba(15, 23, 42, 0.06)",
        lift: "0 2px 4px rgba(15, 23, 42, 0.04), 0 12px 32px rgba(15, 23, 42, 0.08)",
      },
      keyframes: {
        "fade-in": {
          from: { opacity: "0", transform: "translateY(8px)" },
          to: { opacity: "1", transform: "translateY(0)" },
        },
        "pulse-soft": {
          "0%, 100%": { opacity: "1" },
          "50%": { opacity: "0.65" },
        },
      },
      animation: {
        "fade-in": "fade-in 0.4s ease-out",
        "pulse-soft": "pulse-soft 2s ease-in-out infinite",
      },
    },
  },
  plugins: [],
};

export default config;
