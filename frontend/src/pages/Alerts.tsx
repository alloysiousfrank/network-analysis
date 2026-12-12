import { useCallback, useEffect, useMemo, useState } from "react";
import { Crosshair, RefreshCcw, Save, ShieldCheck, ThumbsDown, ThumbsUp, X } from "lucide-react";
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
import type { Alert, FeedbackSummary, Incident } from "../types";

const STATUSES = ["open", "investigating", "acknowledged", "resolved"];
const PRIORITIES = ["critical", "high", "medium", "low"];
const FEEDBACK = [
  { value: "unknown", label: "Not reviewed" },
  { value: "confirmed", label: "Confirmed attack" },
  { value: "false_positive", label: "False positive" },
];

export default function Alerts() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [feedback, setFeedback] = useState<FeedbackSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState("");
  const [priority, setPriority] = useState("");
  const [srcFilter, setSrcFilter] = useState("");
  const [noteDrafts, setNoteDrafts] = useState<Record<number, string>>({});
  const [savingId, setSavingId] = useState<number | null>(null);

  const load = useCallback(() => {
    setLoading(true);
    Promise.all([
      api.alerts({ status: status || undefined, priority: priority || undefined, limit: 300 }),
      api.incidents(12),
      api.feedbackSummary(),
    ])
      .then(([items, groups, summary]) => {
        setAlerts(items);
        setIncidents(groups);
        setFeedback(summary);
        setNoteDrafts(Object.fromEntries(items.map((item) => [item.id, item.note])));
      })
      .catch((err) => setError(errorMessage(err)))
      .finally(() => setLoading(false));
  }, [status, priority]);

  useEffect(load, [load]);

  const visibleAlerts = useMemo(
    () => (srcFilter ? alerts.filter((alert) => alert.src_ip === srcFilter) : alerts),
    [alerts, srcFilter],
  );

  const counts = useMemo(
    () => ({
      open: alerts.filter((item) => item.status === "open").length,
      critical: alerts.filter((item) => item.priority === "critical").length,
      incidents: incidents.length,
    }),
    [alerts, incidents],
  );

  const update = async (
    alert: Alert,
    payload: { status?: string; note?: string; feedback?: string },
  ) => {
    setSavingId(alert.id);
    setError(null);
    try {
      const updated = await api.updateAlert(alert.id, payload);
      setAlerts((items) => items.map((item) => (item.id === updated.id ? updated : item)));
      const summary = await api.feedbackSummary();
      setFeedback(summary);
      const groups = await api.incidents(12);
      setIncidents(groups);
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
        subtitle="Correlated incidents, analyst feedback and the alert queue. Feedback is stored and used to measure real-world precision."
        actions={
          <button className="btn-ghost" onClick={load} disabled={loading}>
            <RefreshCcw className="h-4 w-4" /> Refresh
          </button>
        }
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Alerts in view" value={num(alerts.length)} icon={<Crosshair className="h-5 w-5" />} />
        <StatCard label="Open" value={num(counts.open)} hint={`${num(counts.critical)} critical`} tone="danger" />
        <StatCard
          label="Correlated incidents"
          value={num(counts.incidents)}
          hint="Grouped by source address"
          tone="warning"
        />
        <StatCard
          label="Precision on reviewed"
          value={pct(feedback?.precision_on_reviewed)}
          hint={`${num(feedback?.reviewed)} reviewed by an analyst`}
          tone="success"
          icon={<ShieldCheck className="h-5 w-5" />}
        />
      </div>

      {error && <ErrorBox message={error} />}

      <div className="grid gap-4 xl:grid-cols-[1fr_340px]">
        <Panel
          title="Correlated incidents"
          subtitle="A source that attacks many times becomes one incident, not many alerts"
        >
          {incidents.length ? (
            <div className="grid gap-3 md:grid-cols-2">
              {incidents.slice(0, 6).map((incident) => (
                <button
                  key={incident.src_ip}
                  onClick={() => setSrcFilter(incident.src_ip)}
                  className={`rounded-xl border p-3.5 text-left transition-colors hover:border-accent/60 ${
                    srcFilter === incident.src_ip ? "border-accent/60 bg-accent/5" : "border-line/60 bg-panel2/40"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-sm font-semibold">{incident.src_ip}</span>
                    <PriorityBadge priority={incident.severity} />
                  </div>
                  <div className="mt-2 flex items-center justify-between text-xs text-muted">
                    <span>{incident.alerts} alerts</span>
                    <span>risk {incident.risk_score}/100</span>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1">
                    {incident.categories.slice(0, 3).map((category) => (
                      <Badge key={category.name} tone="slate">
                        {category.name} ×{category.count}
                      </Badge>
                    ))}
                    {incident.mitre.slice(0, 2).map((item) => (
                      <Badge key={item.technique} tone="violet">
                        {item.technique}
                      </Badge>
                    ))}
                  </div>
                  <p className="mt-2 text-[11px] text-muted">
                    Last seen {formatDate(incident.last_seen)} · {incident.feedback.confirmed ?? 0} confirmed
                  </p>
                </button>
              ))}
            </div>
          ) : (
            <p className="py-10 text-center text-sm text-muted">No incidents yet.</p>
          )}
        </Panel>

        <Panel title="Analyst feedback" subtitle="Human review closes the loop">
          {feedback ? (
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-2 text-center">
                <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/10 p-3">
                  <p className="label text-emerald-300">Confirmed</p>
                  <p className="mt-1 text-xl font-bold">{num(feedback.confirmed)}</p>
                </div>
                <div className="rounded-xl border border-rose-500/20 bg-rose-500/10 p-3">
                  <p className="label text-rose-300">False positive</p>
                  <p className="mt-1 text-xl font-bold">{num(feedback.false_positive)}</p>
                </div>
              </div>
              <p className="text-xs text-muted">
                {num(feedback.unknown)} alerts are still unreviewed. Confirmed ÷ reviewed is the measured
                precision of this deployment.
              </p>
              {feedback.false_positives_by_category.length > 0 && (
                <div>
                  <p className="label mb-1.5">False positives by category</p>
                  {feedback.false_positives_by_category.slice(0, 4).map((item) => (
                    <div key={item.attack_cat} className="flex justify-between py-1 text-xs">
                      <span className="text-muted">{item.attack_cat}</span>
                      <span>{item.false_positives}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : (
            <Spinner />
          )}
        </Panel>
      </div>

      <Panel
        title={srcFilter ? `Alerts from ${srcFilter}` : "Alert queue"}
        subtitle="Review each lead, set a status and record whether it was a real attack"
        right={
          <div className="flex flex-wrap items-center gap-2">
            {srcFilter && (
              <button className="btn-ghost px-2.5 py-1.5 text-xs" onClick={() => setSrcFilter("")}>
                <X className="h-3.5 w-3.5" /> Clear source
              </button>
            )}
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
        {loading ? (
          <Spinner />
        ) : visibleAlerts.length === 0 ? (
          <EmptyState title="No alerts" message="Run an analysis to generate investigation alerts." />
        ) : (
          <div className="space-y-3">
            {visibleAlerts.map((alert) => (
              <div key={alert.id} className="rounded-xl border border-line/60 bg-panel2/40 p-3.5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <PriorityBadge priority={alert.priority} />
                    <Badge tone={alert.attack_cat === "Unseen / unusual behaviour" ? "violet" : "slate"}>
                      {alert.attack_cat}
                    </Badge>
                    {alert.mitre_technique && (
                      <Badge tone="cyan">
                        {alert.mitre_technique}
                        {alert.mitre_tactic ? ` · ${alert.mitre_tactic}` : ""}
                      </Badge>
                    )}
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
                {alert.narrative && (
                  <p className="mt-2 rounded-lg border border-line/50 bg-panel px-3 py-2 text-xs leading-relaxed">
                    <span className="font-semibold text-accent">Why: </span>
                    {alert.narrative}
                  </p>
                )}
                {alert.evidence && alert.evidence.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {alert.evidence.map((item) => (
                      <span
                        key={item.feature}
                        className="rounded-md border border-line/60 bg-panel px-2 py-1 font-mono text-[10px] text-muted"
                      >
                        {item.label}: {item.value.toLocaleString()} vs {item.baseline_mean.toLocaleString()}{" "}
                        <span className={item.direction === "higher" ? "text-rose-300" : "text-cyan-300"}>
                          ({item.direction})
                        </span>
                      </span>
                    ))}
                  </div>
                )}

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
                  <select
                    className={`input w-auto py-1.5 text-xs ${
                      alert.feedback === "confirmed"
                        ? "text-emerald-300"
                        : alert.feedback === "false_positive"
                          ? "text-rose-300"
                          : ""
                    }`}
                    value={alert.feedback ?? "unknown"}
                    onChange={(event) => update(alert, { feedback: event.target.value })}
                    disabled={savingId === alert.id}
                  >
                    {FEEDBACK.map((item) => (
                      <option key={item.value} value={item.value}>
                        {item.label}
                      </option>
                    ))}
                  </select>
                  <input
                    className="input min-w-[220px] flex-1 py-1.5 text-xs"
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
                  <button
                    className="btn-ghost px-2.5 py-1.5 text-xs text-emerald-300"
                    onClick={() => update(alert, { feedback: "confirmed", status: "acknowledged" })}
                    disabled={savingId === alert.id}
                  >
                    <ThumbsUp className="h-3.5 w-3.5" /> Real attack
                  </button>
                  <button
                    className="btn-ghost px-2.5 py-1.5 text-xs text-rose-300"
                    onClick={() => update(alert, { feedback: "false_positive", status: "resolved" })}
                    disabled={savingId === alert.id}
                  >
                    <ThumbsDown className="h-3.5 w-3.5" /> False positive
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
