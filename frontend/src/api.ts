import axios from "axios";
import type {
  Alert,
  Analysis,
  AnalysisSummary,
  Dataset,
  DriftReport,
  FeedbackSummary,
  Incident,
  LiveEvent,
  LiveStatus,
  Overview,
  Report,
} from "./types";

const client = axios.create({
  baseURL: import.meta.env.VITE_API_URL ?? "",
  timeout: 180000,
});

export interface PreviewResponse {
  dataset: Dataset;
  columns: string[];
  rows: Record<string, unknown>[];
}

export interface CrossEvalResult {
  analysis_id: number;
  report: Report;
}

export const api = {
  health: () => client.get<{ status: string }>("/api/health").then((r) => r.data),
  datasets: () => client.get<Dataset[]>("/api/datasets").then((r) => r.data),
  uploadDataset: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return client
      .post<Dataset>("/api/datasets/upload", form, { headers: { "Content-Type": "multipart/form-data" } })
      .then((r) => r.data);
  },
  previewDataset: (id: number, limit = 30) =>
    client.get<PreviewResponse>(`/api/datasets/${id}/preview`, { params: { limit } }).then((r) => r.data),
  analyses: (limit = 50) =>
    client.get<AnalysisSummary[]>("/api/analyses", { params: { limit } }).then((r) => r.data),
  analysis: (id: number) => client.get<Analysis>(`/api/analyses/${id}`).then((r) => r.data),
  runAnalysis: (payload: {
    dataset_id: number;
    model_name: string;
    test_size: number;
    anomaly_threshold: number;
  }) => client.post<Analysis>("/api/analyses", payload).then((r) => r.data),
  deleteAnalysis: (id: number) => client.delete(`/api/analyses/${id}`),
  crossEvaluate: (payload: { train_dataset_id: number; test_dataset_id: number; model_name: string }) =>
    client.post<CrossEvalResult>("/api/analyses/cross", payload).then((r) => r.data),
  alerts: (params?: { status?: string; priority?: string; limit?: number }) =>
    client.get<Alert[]>("/api/alerts", { params }).then((r) => r.data),
  updateAlert: (id: number, payload: { status?: string; note?: string }) =>
    client.patch<Alert>(`/api/alerts/${id}`, payload).then((r) => r.data),
  overview: () => client.get<Overview>("/api/dashboard/overview").then((r) => r.data),
  liveStatus: () => client.get<LiveStatus>("/api/live/status").then((r) => r.data),
  liveEvents: (limit = 60) =>
    client.get<LiveEvent[]>("/api/live/events", { params: { limit } }).then((r) => r.data),
  liveHistory: (limit = 100) =>
    client.get<LiveEvent[]>("/api/live/history", { params: { limit } }).then((r) => r.data),
  startLive: (payload: {
    mode: "zeek";
    path?: string;
    interval_ms: number;
    anomaly_threshold: number;
    analysis_id?: number;
  }) => client.post<LiveStatus>("/api/live/start", payload).then((r) => r.data),
  ingestLive: (file: File, analysisId: number, threshold = 0.95) => {
    const form = new FormData();
    form.append("file", file);
    form.append("analysis_id", String(analysisId));
    form.append("anomaly_threshold", String(threshold));
    return client
      .post<{ processed: number; suspicious: number }>("/api/live/ingest", form, {
        headers: { "Content-Type": "multipart/form-data" },
        timeout: 300000,
      })
      .then((r) => r.data);
  },
  stopLive: () => client.post<LiveStatus>("/api/live/stop").then((r) => r.data),
  liveDrift: () => client.get<DriftReport>("/api/live/drift").then((r) => r.data),
  incidents: (limit = 20) =>
    client.get<Incident[]>("/api/incidents", { params: { limit } }).then((r) => r.data),
  feedbackSummary: () =>
    client.get<FeedbackSummary>("/api/feedback/summary").then((r) => r.data),
};

export function errorMessage(error: unknown): string {
  if (axios.isAxiosError(error)) {
    const detail = error.response?.data?.detail;
    if (typeof detail === "string") return detail;
    if (error.code === "ECONNABORTED") return "The request took too long.";
    return error.message;
  }
  return error instanceof Error ? error.message : "Unexpected error";
}
