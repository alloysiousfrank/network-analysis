import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { Download, FileJson, FileSpreadsheet, FileText } from "lucide-react";
import { api, errorMessage } from "../api";
import { useAnalysis } from "../context/AnalysisContext";
import {
  Badge,
  EmptyState,
  ErrorBox,
  num,
  PageHeader,
  Panel,
  pct,
  Spinner,
} from "../components/ui";
import { formatDate } from "../lib/format";
import type { AnalysisSummary } from "../types";

const API_BASE = import.meta.env.VITE_API_URL ?? "";

function DownloadButton({
  href,
  label,
  icon,
}: {
  href: string;
  label: string;
  icon: ReactNode;
}) {
  return (
    <a className="btn-ghost" href={href} download>
      {icon} {label}
    </a>
  );
}

export default function Reports() {
  const { report, analysis, summaries, selectAnalysis, selectedId, loading } = useAnalysis();
  const [history, setHistory] = useState<AnalysisSummary[]>(summaries);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .analyses(100)
      .then(setHistory)
      .catch((err) => setError(errorMessage(err)));
  }, [summaries]);

  if (loading && !report) return <Spinner />;
  if (error) return <ErrorBox message={error} />;
  if (!report || !analysis)
    return (
      <EmptyState
        title="No analysis to export"
        message="Run an analysis first, then download its metrics, alerts and full report."
        action={
          <Link className="btn-primary" to="/detection">
            Run analysis
          </Link>
        }
      />
    );

  const base = `${API_BASE}/api/analyses/${analysis.id}/export`;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Reports"
        subtitle="Download the evaluation results, alert queue and the full machine-readable report."
      />

      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title="Model performance report" subtitle="All supervised baselines plus anomaly and hybrid results">
          <div className="mb-4 space-y-2 text-sm">
            <div className="flex justify-between">
              <span className="text-muted">Dataset</span>
              <span>{analysis.report.dataset.rows.toLocaleString()} records</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted">Active model</span>
              <span>{analysis.report.active_model_label}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted">Hybrid F1</span>
              <span>{pct(analysis.report.hybrid.metrics.f1)}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted">Anomaly recall</span>
              <span>{pct(analysis.report.anomaly.metrics.recall)}</span>
            </div>
          </div>
          <DownloadButton href={`${base}/metrics.csv`} label="Download metrics CSV" icon={<FileSpreadsheet className="h-4 w-4" />} />
        </Panel>

        <Panel title="Alert report" subtitle="Every stored alert with status, reason and analyst notes">
          <div className="mb-4 space-y-2 text-sm">
            <div className="flex justify-between">
              <span className="text-muted">Alerts stored</span>
              <span>{num(analysis.report.alerts.length)}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted">Critical</span>
              <span>{analysis.report.alerts.filter((a) => a.priority === "critical").length}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted">Unseen anomalies</span>
              <span>{analysis.report.alerts.filter((a) => a.score < 0.5).length}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted">Run date</span>
              <span>{formatDate(analysis.created_at)}</span>
            </div>
          </div>
          <DownloadButton href={`${base}/alerts.csv`} label="Download alerts CSV" icon={<FileText className="h-4 w-4" />} />
        </Panel>

        <Panel title="Full analysis report" subtitle="Metrics, EDA, SHAP, graph, alerts and timings as JSON">
          <div className="mb-4 space-y-2 text-sm">
            <div className="flex justify-between">
              <span className="text-muted">Analysis</span>
              <span className="font-mono">#{analysis.id}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted">Explainability</span>
              <span>{analysis.report.explanation.method}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted">Graph nodes</span>
              <span>{num(analysis.report.graph.summary.nodes)}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted">Pipeline time</span>
              <span>{analysis.report.timings.total_seconds.toFixed(1)} s</span>
            </div>
          </div>
          <DownloadButton href={`${base}.json`} label="Download full JSON" icon={<FileJson className="h-4 w-4" />} />
        </Panel>
      </div>

      <Panel title="Export another run" subtitle="All stored analyses with completed reports">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr className="border-b border-line/70">
                <th className="th">Run</th>
                <th className="th">Dataset</th>
                <th className="th">Model</th>
                <th className="th">Rows</th>
                <th className="th">Created</th>
                <th className="th text-right">Exports</th>
              </tr>
            </thead>
            <tbody>
              {history.map((item) => (
                <tr key={item.id} className="border-b border-line/40 last:border-0">
                  <td className="td font-mono text-xs">
                    #{item.id}{" "}
                    {selectedId === item.id && <Badge tone="cyan">active</Badge>}
                  </td>
                  <td className="td max-w-[220px] truncate">{item.dataset_name ?? "—"}</td>
                  <td className="td capitalize">{item.model_name.replace(/_/g, " ")}</td>
                  <td className="td">{num(item.rows)}</td>
                  <td className="td text-xs text-muted">{formatDate(item.created_at)}</td>
                  <td className="td">
                    <div className="flex flex-wrap justify-end gap-2">
                      <button
                        className="btn-ghost px-2.5 py-1.5 text-xs"
                        onClick={() => selectAnalysis(item.id)}
                        disabled={item.status !== "completed"}
                      >
                        Select
                      </button>
                      {item.status === "completed" && (
                        <>
                          <a
                            className="btn-ghost px-2.5 py-1.5 text-xs"
                            href={`${API_BASE}/api/analyses/${item.id}/export/metrics.csv`}
                            download
                          >
                            <Download className="h-3.5 w-3.5" /> Metrics
                          </a>
                          <a
                            className="btn-ghost px-2.5 py-1.5 text-xs"
                            href={`${API_BASE}/api/analyses/${item.id}/export/alerts.csv`}
                            download
                          >
                            <Download className="h-3.5 w-3.5" /> Alerts
                          </a>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <p className="text-xs text-muted">
        Reports are generated from stored analysis records. Use the JSON file for the research appendix and
        keep the CSV files with the project submission.
      </p>
    </div>
  );
}
