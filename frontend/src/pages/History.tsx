import { useState } from "react";
import { Link } from "react-router-dom";
import { Eye, Trash2 } from "lucide-react";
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
import { formatDate, formatDuration } from "../lib/format";

export default function History() {
  const { summaries, refresh, selectAnalysis, selectedId, loading } = useAnalysis();
  const [error, setError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<number | null>(null);

  const remove = async (id: number) => {
    if (!window.confirm(`Delete analysis #${id} and its alerts?`)) return;
    setDeleting(id);
    setError(null);
    try {
      await api.deleteAnalysis(id);
      if (selectedId === id) selectAnalysis(null);
      await refresh();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setDeleting(null);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Analysis History"
        subtitle="Every detection run is stored with its metrics, alerts and explanation report."
      />

      {error && <ErrorBox message={error} />}

      <Panel title="Runs" subtitle={`${summaries.length} stored analyses`}>
        {loading ? (
          <Spinner />
        ) : summaries.length === 0 ? (
          <EmptyState
            title="No analyses yet"
            message="Run the hybrid detection engine to create your first analysis."
            action={
              <Link className="btn-primary" to="/detection">
                Run analysis
              </Link>
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-line/70">
                  <th className="th">Run</th>
                  <th className="th">Dataset</th>
                  <th className="th">Model</th>
                  <th className="th">Rows</th>
                  <th className="th">Flagged</th>
                  <th className="th">Duration</th>
                  <th className="th">Status</th>
                  <th className="th">Created</th>
                  <th className="th text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {summaries.map((item) => (
                  <tr key={item.id} className="border-b border-line/40 last:border-0">
                    <td className="td font-mono text-xs">#{item.id}</td>
                    <td className="td max-w-[240px] truncate">{item.dataset_name ?? `Dataset ${item.dataset_id}`}</td>
                    <td className="td capitalize">{item.model_name.replace(/_/g, " ")}</td>
                    <td className="td">{num(item.rows)}</td>
                    <td className="td">{num(item.flagged)}</td>
                    <td className="td">{formatDuration(item.duration_seconds)}</td>
                    <td className="td">
                      <Badge tone={item.status === "completed" ? "green" : item.status === "failed" ? "red" : "amber"}>
                        {item.status}
                      </Badge>
                    </td>
                    <td className="td text-xs text-muted">{formatDate(item.created_at)}</td>
                    <td className="td">
                      <div className="flex justify-end gap-2">
                        <button
                          className="btn-ghost px-2.5 py-1.5 text-xs"
                          onClick={() => selectAnalysis(item.id)}
                          disabled={item.status !== "completed" || selectedId === item.id}
                        >
                          <Eye className="h-3.5 w-3.5" />
                          {selectedId === item.id ? "Selected" : "Open"}
                        </button>
                        <button
                          className="btn-ghost px-2.5 py-1.5 text-xs text-rose-300 hover:border-rose-500/50"
                          onClick={() => remove(item.id)}
                          disabled={deleting === item.id}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <p className="text-xs text-muted">
        Tip: open a run, then use the page menu to inspect its attacks, anomalies, explanations, graph and
        performance. Selected run: {selectedId ? `#${selectedId}` : "none"}.
      </p>
    </div>
  );
}
