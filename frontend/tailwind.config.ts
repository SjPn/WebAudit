import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: ["class"],
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        border: "hsl(217 28% 16%)",
        background: "hsl(222 47% 5%)",
        foreground: "hsl(210 40% 96%)",
        card: "hsl(222 40% 8%)",
        primary: { DEFAULT: "hsl(199 89% 48%)", foreground: "hsl(222 47% 6%)" },
        destructive: { DEFAULT: "hsl(0 72% 55%)", foreground: "hsl(210 40% 98%)" },
        muted: { DEFAULT: "hsl(217 28% 14%)", foreground: "hsl(215 18% 58%)" },
        accent: { DEFAULT: "hsl(217 33% 14%)", foreground: "hsl(210 40% 98%)" },
      },
      borderRadius: {
        lg: "0.625rem",
        md: "0.5rem",
        sm: "0.25rem",
      },
      keyframes: {
        "fade-in": {
          from: { opacity: "0", transform: "translateY(6px)" },
          to: { opacity: "1", transform: "translateY(0)" },
        },
        "pulse-soft": {
          "0%, 100%": { opacity: "1" },
          "50%": { opacity: "0.6" },
        },
      },
      animation: {
        "fade-in": "fade-in 0.35s ease-out",
        "pulse-soft": "pulse-soft 2s ease-in-out infinite",
      },
    },
  },
  plugins: [],
};

export default config;
