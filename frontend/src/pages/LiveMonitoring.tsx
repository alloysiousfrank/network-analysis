import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Activity, CircleStop, Radio, ShieldAlert, Upload, Waves } from "lucide-react";
import { api, errorMessage } from "../api";
import { useAnalysis } from "../context/AnalysisContext";
import {
  Badge,
  chartTooltipStyle,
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
import type { DriftReport, LiveEvent, LiveStatus } from "../types";

export default function LiveMonitoring() {
  const { selectedId, analysis } = useAnalysis();
  const [status, setStatus] = useState<LiveStatus | null>(null);
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const [history, setHistory] = useState<LiveEvent[]>([]);
  const [drift, setDrift] = useState<DriftReport | null>(null);
  const [path, setPath] = useState("/opt/zeek/logs/current/conn.log");
  const [intervalMs, setIntervalMs] = useState(900);
  const [threshold, setThreshold] = useState(0.95);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const initialised = useRef(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    try {
      const [current, recent, stored, driftReport] = await Promise.all([
        api.liveStatus(),
        api.liveEvents(60),
        api.liveHistory(60),
        api.liveDrift(),
      ]);
      setStatus(current);
      if (recent.length) setEvents(recent);
      setHistory(stored);
      setDrift(driftReport);
      setError(null);
    } catch (err) {
      setError(errorMessage(err));
    }
  }, []);

  useEffect(() => {
    load().finally(() => {
      initialised.current = true;
    });
    const timer = window.setInterval(load, 2000);
    return () => window.clearInterval(timer);
  }, [load]);

  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      const next = await api.startLive({
        mode: "zeek",
        path,
        interval_ms: intervalMs,
        anomaly_threshold: threshold,
        analysis_id: selectedId ?? undefined,
      });
      setStatus(next);
      setEvents([]);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const ingestLog = async (file: File | undefined) => {
    if (!file || !selectedId) return;
    setBusy(true);
    setError(null);
    try {
      const result = await api.ingestLive(file, selectedId, threshold);
      await load();
      setEvents(await api.liveEvents(60));
      if (result.processed === 0) {
        setError("No Zeek records found. Use a conn.log with a #fields header or JSON lines.");
      }
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
      if (fileRef.current) fileRef.current.value = "";
    }
  };

  const stop = async () => {
    setBusy(true);
    try {
      setStatus(await api.stopLive());
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const chartData = [...events]
    .slice(-30)
    .reverse()
    .map((event, index) => ({
      label: `#${index + 1}`,
      score: Number((event.score * 100).toFixed(1)),
      anomaly: Number((event.anomaly_score * 100).toFixed(1)),
    }));

  const running = Boolean(status?.running);
  const rows = running ? events : history;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Live Monitoring"
        subtitle="Score real Zeek conn.log traffic from your authorised network. Upload a log, or tail it on a local server. Only real captured flows are processed."
        actions={
          running ? (
            <button className="btn-ghost text-rose-300" onClick={stop} disabled={busy}>
              <CircleStop className="h-4 w-4" /> Stop monitoring
            </button>
          ) : (
            <button className="btn-primary" onClick={start} disabled={busy || !analysis}>
              <Radio className="h-4 w-4" /> {busy ? "Starting…" : "Start monitoring"}
            </button>
          )
        }
      />

      {error && <ErrorBox message={error} />}

      {!analysis && (
        <EmptyState
          title="Run an analysis first"
          message="Live monitoring needs a trained model and its anomaly threshold."
          action={
            <Link className="btn-primary" to="/detection">
              Run analysis
            </Link>
          }
        />
      )}

      {analysis && (
        <Panel
          title="Capture source"
          subtitle={`Scored with analysis #${analysis.id} · ${analysis.report.active_model_label}`}
        >
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
            <div className="xl:col-span-2">
              <label className="label mb-1.5 block">Zeek conn.log path on this server</label>
              <input
                className="input font-mono text-xs"
                value={path}
                onChange={(event) => setPath(event.target.value)}
                disabled={running}
                placeholder="/opt/zeek/logs/current/conn.log"
              />
            </div>
            <div>
              <label className="label mb-1.5 block">Or upload a real conn.log</label>
              <button
                className="btn-ghost w-full justify-center"
                onClick={() => fileRef.current?.click()}
                disabled={busy || running}
              >
                <Upload className="h-4 w-4" /> Score uploaded log
              </button>
              <input
                ref={fileRef}
                type="file"
                accept=".log,.tsv,.json,.txt"
                className="hidden"
                onChange={(event) => ingestLog(event.target.files?.[0])}
              />
            </div>
            <div>
              <label className="label mb-1.5 block">Interval · {intervalMs} ms</label>
              <input
                type="range"
                min={200}
                max={3000}
                step={100}
                value={intervalMs}
                onChange={(event) => setIntervalMs(Number(event.target.value))}
                disabled={running}
                className="w-full accent-cyan-400"
              />
            </div>
            <div>
              <label className="label mb-1.5 block">Anomaly threshold · {threshold.toFixed(2)}</label>
              <input
                type="range"
                min={0.7}
                max={0.99}
                step={0.01}
                value={threshold}
                onChange={(event) => setThreshold(Number(event.target.value))}
                disabled={running}
                className="w-full accent-cyan-400"
              />
            </div>
          </div>
          <p className="mt-3 text-xs text-muted">
            Zeek is free and open source. Install it on the capture host, run it on an authorised test
            network, then upload the <span className="font-mono">conn.log</span> or point this field at it
            on a local server. For continuous remote capture, run the agent in
            <span className="font-mono"> scripts/zeek_agent.py</span>. See docs/LIVE_MONITORING.md.
          </p>
        </Panel>
      )}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Monitor status"
          value={running ? "Running" : "Stopped"}
          hint="Zeek conn.log"
          tone={running ? "success" : "default"}
          icon={<Waves className="h-5 w-5" />}
        />
        <StatCard label="Flows processed" value={num(status?.processed)} hint="This session" />
        <StatCard
          label="Suspicious flows"
          value={num(status?.suspicious)}
          hint={`${pct(status?.processed ? (status.suspicious ?? 0) / status.processed : 0)} of traffic`}
          tone="danger"
          icon={<ShieldAlert className="h-5 w-5" />}
        />
        <StatCard
          label="Stored events"
          value={num(status?.stored_events)}
          hint={`${num(status?.stored_suspicious)} suspicious in history`}
          icon={<Activity className="h-5 w-5" />}
        />
      </div>

      {status?.error && <ErrorBox message={status.error} />}

      <div className="grid gap-4 xl:grid-cols-[1fr_360px]">
        <Panel
          title="Real-time risk stream"
          subtitle="Attack probability and anomaly score for recent flows"
          right={running ? <Badge tone="green">live</Badge> : <Badge tone="slate">idle</Badge>}
        >
          <div className="h-72">
            {chartData.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData} margin={{ left: -12 }}>
                  <defs>
                    <linearGradient id="riskGradient" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#f43f5e" stopOpacity={0.5} />
                      <stop offset="100%" stopColor="#f43f5e" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="anomalyGradient" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#22d3ee" stopOpacity={0.4} />
                      <stop offset="100%" stopColor="#22d3ee" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="#1e3047" strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="label" tick={{ fill: "#8ba3bd", fontSize: 10 }} axisLine={false} tickLine={false} />
                  <YAxis domain={[0, 100]} tick={{ fill: "#8ba3bd", fontSize: 10 }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={chartTooltipStyle} />
                  <Area type="monotone" dataKey="score" stroke="#f43f5e" fill="url(#riskGradient)" strokeWidth={2} />
                  <Area type="monotone" dataKey="anomaly" stroke="#22d3ee" fill="url(#anomalyGradient)" strokeWidth={2} />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <p className="grid h-full place-items-center text-sm text-muted">
                {running ? "Waiting for the first flows…" : "Start monitoring to see live scores."}
              </p>
            )}
          </div>
          <div className="mt-3 flex gap-4 text-xs text-muted">
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-rose-500" /> attack probability
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-cyan-400" /> anomaly score
            </span>
          </div>
        </Panel>

        <Panel title="Capture guide" subtitle="Authorised test network only">
          <ol className="space-y-3 text-xs text-muted">
            <li>
              <span className="font-semibold text-ink">1. Install Zeek</span>
              <p className="mt-0.5">
                Free and open source. Docker: <span className="font-mono">docker run -it zeek/zeek</span>.
              </p>
            </li>
            <li>
              <span className="font-semibold text-ink">2. Capture</span>
              <p className="mt-0.5 font-mono">sudo zeek -i eth0</p>
            </li>
            <li>
              <span className="font-semibold text-ink">3. Send the log</span>
              <p className="mt-0.5">Upload the conn.log, or run the agent to stream new lines.</p>
            </li>
            <li>
              <span className="font-semibold text-ink">4. Watch alerts</span>
              <p className="mt-0.5">
                Suspicious flows appear below and in Investigation Alerts. Anomalies are leads, not
                confirmed attacks.
              </p>
            </li>
          </ol>
        </Panel>
      </div>

      <Panel
        title="Behavioural drift"
        subtitle="Population Stability Index (PSI): live traffic compared with the training distribution"
        right={
          drift?.status === "ok" ? (
            <Badge
              tone={
                drift.level === "shifted" ? "red" : drift.level === "watch" ? "amber" : "green"
              }
            >
              {drift.level}
            </Badge>
          ) : (
            <Badge tone="slate">{drift?.status ?? "waiting"}</Badge>
          )
        }
      >
        {drift?.status === "ok" ? (
          <div className="space-y-3">
            <p className="text-sm text-muted">{drift.verdict}</p>
            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {drift.features.map((item) => (
                <div key={item.feature} className="rounded-lg border border-line/60 bg-panel2/40 p-2.5">
                  <div className="flex items-center justify-between text-xs">
                    <span>{item.label}</span>
                    <span
                      className={
                        item.status === "shifted"
                          ? "text-rose-300"
                          : item.status === "watch"
                            ? "text-amber-300"
                            : "text-emerald-300"
                      }
                    >
                      PSI {item.psi.toFixed(3)}
                    </span>
                  </div>
                  <div className="mt-1.5 h-1.5 rounded-full bg-panel">
                    <div
                      className={
                        item.status === "shifted"
                          ? "h-1.5 rounded-full bg-rose-400"
                          : item.status === "watch"
                            ? "h-1.5 rounded-full bg-amber-400"
                            : "h-1.5 rounded-full bg-emerald-400"
                      }
                      style={{ width: `${Math.min(100, item.psi * 200)}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
            <p className="text-[11px] text-muted">
              PSI below 0.10 is stable, 0.10–0.25 needs watching, above 0.25 means the live traffic has
              shifted. A shifted feature is a reason to retrain, not a cyberattack.
            </p>
          </div>
        ) : (
          <p className="py-6 text-center text-sm text-muted">{drift?.verdict ?? "Start monitoring to collect a drift window."}</p>
        )}
      </Panel>

      <Panel
        title={running ? "Live event stream" : "Recent stored events"}
        subtitle={running ? "Newest flows first" : "Loaded from the database"}
      >
        {rows.length ? (
          <div className="max-h-[480px] overflow-auto">
            <table className="w-full">
              <thead className="sticky top-0 bg-panel">
                <tr className="border-b border-line/70">
                  <th className="th">Time</th>
                  <th className="th">Source</th>
                  <th className="th">Destination</th>
                  <th className="th">Proto</th>
                  <th className="th">Category</th>
                  <th className="th">Risk</th>
                  <th className="th">Anomaly</th>
                  <th className="th">Priority</th>
                </tr>
              </thead>
              <tbody>
                {[...rows].reverse().map((event) => (
                  <tr key={`${event.id}-${event.timestamp}`} className="border-b border-line/40 last:border-0">
                    <td className="td text-xs text-muted">{formatDate(event.timestamp)}</td>
                    <td className="td font-mono text-xs">{event.src_ip}</td>
                    <td className="td font-mono text-xs">{event.dst_ip}</td>
                    <td className="td text-xs">{event.protocol}</td>
                    <td className="td">
                      <Badge tone={event.attack_cat === "Unseen / unusual behaviour" ? "violet" : "slate"}>
                        {event.attack_cat}
                      </Badge>
                    </td>
                    <td className="td">{pct(event.score)}</td>
                    <td className="td">{event.anomaly_score.toFixed(2)}</td>
                    <td className="td">
                      {event.priority === "normal" ? (
                        <Badge tone="slate">normal</Badge>
                      ) : (
                        <PriorityBadge priority={event.priority} />
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="py-10 text-center text-sm text-muted">No live events yet.</p>
        )}
      </Panel>
    </div>
  );
}
