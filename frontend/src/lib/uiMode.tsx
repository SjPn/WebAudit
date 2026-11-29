"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

export type UiMode = "owner" | "specialist";

const STORAGE_KEY = "webaudit.uiMode";

type UiModeContextValue = {
  mode: UiMode;
  setMode: (m: UiMode) => void;
  isOwner: boolean;
  isSpecialist: boolean;
};

const UiModeContext = createContext<UiModeContextValue | null>(null);

function readStored(): UiMode {
  if (typeof window === "undefined") return "owner";
  try {
    const v = localStorage.getItem(STORAGE_KEY);
    if (v === "specialist" || v === "owner") return v;
  } catch {
    /* ignore */
  }
  return "owner";
}

export function UiModeProvider({ children }: { children: ReactNode }) {
  const [mode, setModeState] = useState<UiMode>("owner");
  const [ready, setReady] = useState(false);

  useEffect(() => {
    setModeState(readStored());
    setReady(true);
  }, []);

  const setMode = useCallback((m: UiMode) => {
    setModeState(m);
    try {
      localStorage.setItem(STORAGE_KEY, m);
    } catch {
      /* ignore */
    }
  }, []);

  const value = useMemo(
    () => ({
      mode,
      setMode,
      isOwner: mode === "owner",
      isSpecialist: mode === "specialist",
    }),
    [mode, setMode]
  );

  // Avoid hydration mismatch flashes: still render children with default owner
  void ready;

  return <UiModeContext.Provider value={value}>{children}</UiModeContext.Provider>;
}

export function useUiMode(): UiModeContextValue {
  const ctx = useContext(UiModeContext);
  if (!ctx) {
    return {
      mode: "owner",
      setMode: () => undefined,
      isOwner: true,
      isSpecialist: false,
    };
  }
  return ctx;
}
