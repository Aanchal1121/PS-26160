import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { fetchHealth } from "../api/analyses";
import type { HealthStatus } from "../types/analysis";

interface AnalysisContextValue {
  activeAnalysisId: string | null;
  setActiveAnalysisId: (id: string | null) => void;
  health: HealthStatus | null;
  apiOnline: boolean;
  refreshHealth: () => Promise<void>;
}

const AnalysisContext = createContext<AnalysisContextValue>({
  activeAnalysisId: null,
  setActiveAnalysisId: () => undefined,
  health: null,
  apiOnline: false,
  refreshHealth: async () => undefined,
});

export function AnalysisProvider({ children }: { children: ReactNode }) {
  const [activeAnalysisId, setActiveAnalysisId] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [apiOnline, setApiOnline] = useState(false);

  const refreshHealth = async () => {
    try {
      const res = await fetchHealth();
      setHealth(res);
      setApiOnline(res.status === "ok");
    } catch {
      setHealth(null);
      setApiOnline(false);
    }
  };

  useEffect(() => {
    void refreshHealth();
    const timer = window.setInterval(() => {
      void refreshHealth();
    }, 30000);
    return () => window.clearInterval(timer);
  }, []);

  return (
    <AnalysisContext.Provider
      value={{ activeAnalysisId, setActiveAnalysisId, health, apiOnline, refreshHealth }}
    >
      {children}
    </AnalysisContext.Provider>
  );
}

export function useAnalysisContext() {
  return useContext(AnalysisContext);
}
