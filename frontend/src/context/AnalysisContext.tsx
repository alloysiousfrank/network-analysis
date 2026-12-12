import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { api, errorMessage } from "../api";
import type { Analysis, AnalysisSummary, Report } from "../types";

interface AnalysisState {
  summaries: AnalysisSummary[];
  selectedId: number | null;
  analysis: Analysis | null;
  report: Report | null;
  loading: boolean;
  error: string | null;
  selectAnalysis: (id: number | null) => void;
  refresh: () => Promise<void>;
}

const AnalysisContext = createContext<AnalysisState | null>(null);

const STORAGE_KEY = "netsentry.selectedAnalysis";

export function AnalysisProvider({ children }: { children: React.ReactNode }) {
  const [summaries, setSummaries] = useState<AnalysisSummary[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(() => {
    const stored = localStorage.getItem(STORAGE_KEY);
    return stored ? Number(stored) : null;
  });
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [validated, setValidated] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const selectAnalysis = useCallback((id: number | null) => {
    setSelectedId(id);
    if (id) localStorage.setItem(STORAGE_KEY, String(id));
    else localStorage.removeItem(STORAGE_KEY);
  }, []);

  const refresh = useCallback(async () => {
    try {
      const list = await api.analyses(60);
      setSummaries(list);
      setError(null);
      let target = selectedId;
      if (!target || !list.some((item) => item.id === target && item.status === "completed")) {
        target = list.find((item) => item.status === "completed")?.id ?? null;
        selectAnalysis(target);
      }
      setValidated(true);
    } catch (err) {
      setError(errorMessage(err));
      setValidated(true);
    }
  }, [selectedId, selectAnalysis]);

  useEffect(() => {
    refresh().finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    let cancelled = false;
    if (!selectedId || !validated) {
      if (!selectedId) setAnalysis(null);
      return;
    }
    setLoading(true);
    api
      .analysis(selectedId)
      .then((data) => {
        if (!cancelled) setAnalysis(data);
      })
      .catch((err) => {
        if (!cancelled) setError(errorMessage(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId, validated]);

  const value = useMemo<AnalysisState>(
    () => ({
      summaries,
      selectedId,
      analysis,
      report: analysis?.report ?? null,
      loading,
      error,
      selectAnalysis,
      refresh,
    }),
    [summaries, selectedId, analysis, loading, error, selectAnalysis, refresh],
  );

  return <AnalysisContext.Provider value={value}>{children}</AnalysisContext.Provider>;
}

export function useAnalysis(): AnalysisState {
  const ctx = useContext(AnalysisContext);
  if (!ctx) throw new Error("useAnalysis must be used inside AnalysisProvider");
  return ctx;
}
