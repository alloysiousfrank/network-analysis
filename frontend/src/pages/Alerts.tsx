import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCcw, Save } from "lucide-react";
import { api, errorMessage } from "../api";
import {
  Badge,
  EmptyState,
  ErrorBox,
  num,
  PageHeader,
  Panel,
  pct,
  PriorityBadge,
  Spinner,
  StatCard,
} from "../components/ui";
import { formatDate } from "../lib/format";
import type { Alert } from "../types";

const STATUSES = ["open", "investigating", "acknowledged", "resolved"];
const PRIORITIES = ["critical", "high", "medium", "low"];

export default function Alerts() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState("");
  const [priority, setPriority] = useState("");
  const [noteDrafts, setNoteDrafts] = useState<Record<number, string>>({});
  const [savingId, setSavingId] = useState<number | null>(null);

  const load = useCallback(() => {
    setLoading(true);
    api
      .alerts({ status: status || undefined, priority: priority || undefined, limit: 300 })
      .then((items) => {
        setAlerts(items);
        setNoteDrafts(Object.fromEntries(items.map((item) => [item.id, item.note])));
      })
      .catch((err) => setError(errorMessage(err)))
      .finally(() => setLoading(false));
  }, [status, priority]);

  useEffect(load, [load]);

  const counts = useMemo(
    () => ({
      total: alerts.length,
      open: alerts.filter((item) => item.status === "open").length,
      critical: alerts.filter((item) => item.priority === "critical").length,
      investigating: alerts.filter((item) => item.status === "investigating").length,
    }),
    [alerts],
  );

  const update = async (alert: Alert, payload: { status?: string; note?: string }) => {
    setSavingId(alert.id);
    setError(null);
    try {
      const updated = await api.updateAlert(alert.id, payload);
      setAlerts((items) => items.map((item) => (item.id === updated.id ? updated : item)));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSavingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Investigation Alerts"
        subtitle="Suspicious records from every analysis. Set a status and keep analyst notes to track the investigation."
        actions={
          <button className="btn-ghost" onClick={load} disabled={loading}>
            <RefreshCcw className="h-4 w-4" /> Refresh
          </button>
        }
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Alerts in view" value={num(counts.total)} />
        <StatCard label="Open" value={num(counts.open)} tone="danger" />
        <StatCard label="Critical" value={num(counts.critical)} tone="danger" />
        <StatCard label="Investigating" value={num(counts.investigating)} tone="warning" />
      </div>

      <Panel
        title="Alert queue"
        subtitle="Update the status or add an analyst note"
        right={
          <div className="flex gap-2">
            <select className="input w-auto py-1.5 text-xs" value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">All statuses</option>
              {STATUSES.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
            <select
              className="input w-auto py-1.5 text-xs"
              value={priority}
              onChange={(e) => setPriority(e.target.value)}
            >
              <option value="">All priorities</option>
              {PRIORITIES.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </div>
        }
      >
        {error && <div className="mb-3"><ErrorBox message={error} /></div>}
        {loading ? (
          <Spinner />
        ) : alerts.length === 0 ? (
          <EmptyState title="No alerts" message="Run an analysis to generate investigation alerts." />
        ) : (
          <div className="space-y-3">
            {alerts.map((alert) => (
              <div key={alert.id} className="rounded-xl border border-line/60 bg-panel2/40 p-3.5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <PriorityBadge priority={alert.priority} />
                    <Badge tone={alert.attack_cat === "Unseen / unusual behaviour" ? "violet" : "slate"}>
                      {alert.attack_cat}
                    </Badge>
                    <span className="font-mono text-xs text-ink/80">
                      {alert.src_ip} → {alert.dst_ip}
                    </span>
                    <span className="text-[11px] text-muted">{formatDate(alert.created_at)}</span>
                  </div>
                  <div className="flex items-center gap-3 text-xs text-muted">
                    <span>
                      Risk <span className="font-mono text-ink">{pct(alert.score)}</span>
                    </span>
                    <span>
                      Anomaly <span className="font-mono text-ink">{alert.anomaly_score.toFixed(2)}</span>
                    </span>
                  </div>
                </div>
                <p className="mt-2 text-xs text-muted">{alert.reason}</p>
                <div className="mt-3 flex flex-wrap items-center gap-2">
                  <select
                    className="input w-auto py-1.5 text-xs"
                    value={alert.status}
                    onChange={(event) => update(alert, { status: event.target.value })}
                    disabled={savingId === alert.id}
                  >
                    {STATUSES.map((item) => (
                      <option key={item} value={item}>
                        {item}
                      </option>
                    ))}
                  </select>
                  <input
                    className="input min-w-[240px] flex-1 py-1.5 text-xs"
                    placeholder="Analyst note…"
                    value={noteDrafts[alert.id] ?? ""}
                    onChange={(event) =>
                      setNoteDrafts((drafts) => ({ ...drafts, [alert.id]: event.target.value }))
                    }
                  />
                  <button
                    className="btn-ghost px-2.5 py-1.5 text-xs"
                    onClick={() => update(alert, { note: noteDrafts[alert.id] ?? "" })}
                    disabled={savingId === alert.id}
                  >
                    <Save className="h-3.5 w-3.5" /> Save note
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}
