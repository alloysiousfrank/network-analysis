import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { BellRing, Database, Gauge, ShieldAlert, Sparkles } from "lucide-react";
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
import type { Overview as OverviewData } from "../types";

const LABEL_COLORS = ["#22d3ee", "#f43f5e"];
const PRIORITY_COLORS = ["#f43f5e", "#f59e0b", "#22d3ee", "#64748b"];

export default function Overview() {
  const { report, analysis, loading } = useAnalysis();
  const [data, setData] = useState<OverviewData | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .overview()
      .then(setData)
      .catch((err) => setError(errorMessage(err)));
  }, []);

  if (error) return <ErrorBox message={error} />;
  if (loading && !report) return <Spinner label="Loading security overview…" />;

  if (!report) {
    return (
      <>
        <PageHeader
          title="Security Overview"
          subtitle="Hybrid network intrusion detection across UNSW-NB15 and CICIDS2017."
        />
        <EmptyState
          title="No analysis yet"
          message="Choose a dataset and run the hybrid detection engine to populate the dashboard."
          action={
            <Link className="btn-primary" to="/detection">
              Run an analysis
            </Link>
          }
        />
      </>
    );
  }

  const labels = Object.entries(report.eda.label_distribution).map(([name, value]) => ({
    name: name === "1" ? "Attack" : "Normal",
    value,
  }));
  const attackCats = Object.entries(report.eda.attack_cat_distribution)
    .filter(([name]) => name !== "Normal")
    .map(([name, value]) => ({ name, value }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 8);
  const comparisons = report.comparison.map((model) => ({
    name: model.name.replace("Logistic Regression", "Logistic Reg."),
    precision: Number((model.precision * 100).toFixed(1)),
    recall: Number((model.recall * 100).toFixed(1)),
    f1: Number((model.f1 * 100).toFixed(1)),
  }));
  const priorityData = Object.entries(data?.alerts.by_priority ?? {}).map(([name, value]) => ({
    name,
    value,
  }));

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Overview"
        subtitle={`Analysis #${analysis?.id} · ${data?.latest_analysis?.dataset ?? "dataset"} · ${report.active_model_label}`}
        actions={
          <>
            <Link className="btn-ghost" to="/detection">
              New analysis
            </Link>
            <Link className="btn-primary" to="/alerts">
              Investigate alerts
            </Link>
          </>
        }
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <StatCard
          label="Datasets"
          value={num(data?.datasets)}
          hint={`${num(data?.analyses)} analyses recorded`}
          icon={<Database className="h-5 w-5" />}
        />
        <StatCard
          label="Records analysed"
          value={num(report.dataset.rows)}
          hint={`${num(report.dataset.train_rows)} train / ${num(report.dataset.test_rows)} test`}
          icon={<Gauge className="h-5 w-5" />}
        />
        <StatCard
          label="Hybrid recall"
          value={pct(report.hybrid.metrics.recall)}
          hint={`${pct(report.hybrid.metrics.precision)} precision · ${num(report.hybrid.flagged)} flagged`}
          tone="success"
          icon={<ShieldAlert className="h-5 w-5" />}
        />
        <StatCard
          label="Unknown anomalies"
          value={num(report.anomaly.flagged)}
          hint={`threshold ${report.anomaly.threshold.toFixed(2)} · ${pct(report.anomaly.metrics.precision)} precision`}
          tone="warning"
          icon={<Sparkles className="h-5 w-5" />}
        />
        <StatCard
          label="Open alerts"
          value={num(data?.alerts.open)}
          hint={`${num(data?.alerts.critical_open)} critical`}
          tone="danger"
          icon={<BellRing className="h-5 w-5" />}
        />
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Panel title="Normal vs attack traffic" subtitle="Ground-truth class balance in the selected dataset">
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={labels} dataKey="value" nameKey="name" innerRadius={62} outerRadius={92} paddingAngle={3}>
                  {labels.map((_, index) => (
                    <Cell key={index} fill={LABEL_COLORS[index % LABEL_COLORS.length]} stroke="#0c1523" />
                  ))}
                </Pie>
                <Tooltip contentStyle={chartTooltipStyle} />
                <Legend verticalAlign="bottom" iconType="circle" />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-2 gap-2 text-center">
            {labels.map((item, index) => (
              <div key={item.name} className="rounded-xl border border-line/60 bg-panel2/50 p-2.5">
                <p className="text-[11px] text-muted">{item.name}</p>
                <p className="text-sm font-semibold" style={{ color: LABEL_COLORS[index] }}>
                  {num(item.value)}
                </p>
              </div>
            ))}
          </div>
        </Panel>

        <Panel title="Attack categories" subtitle="Known attack types present in the dataset">
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={attackCats} layout="vertical" margin={{ left: 8, right: 16 }}>
                <CartesianGrid stroke="#1e3047" strokeDasharray="3 3" horizontal={false} />
                <XAxis type="number" tick={{ fill: "#8ba3bd", fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis
                  dataKey="name"
                  type="category"
                  width={96}
                  tick={{ fill: "#8ba3bd", fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip contentStyle={chartTooltipStyle} />
                <Bar dataKey="value" radius={[0, 6, 6, 0]} fill="#22d3ee" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Alert priority" subtitle="Open and closed investigation alerts">
          {priorityData.length ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={priorityData} dataKey="value" nameKey="name" outerRadius={92} label>
                    {priorityData.map((_, index) => (
                      <Cell key={index} fill={PRIORITY_COLORS[index % PRIORITY_COLORS.length]} stroke="#0c1523" />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={chartTooltipStyle} />
                  <Legend verticalAlign="bottom" iconType="circle" />
                </PieChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="py-16 text-center text-sm text-muted">No alerts yet.</p>
          )}
        </Panel>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Detector comparison" subtitle="Precision, recall and F1 on the held-out test split (%)">
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={comparisons} margin={{ left: -10, right: 8 }}>
                <CartesianGrid stroke="#1e3047" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: "#8ba3bd", fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis domain={[0, 100]} tick={{ fill: "#8ba3bd", fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={chartTooltipStyle} />
                <Legend iconType="circle" />
                <Bar dataKey="precision" fill="#22d3ee" radius={[4, 4, 0, 0]} />
                <Bar dataKey="recall" fill="#a78bfa" radius={[4, 4, 0, 0]} />
                <Bar dataKey="f1" fill="#34d399" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Analysis timeline" subtitle="Hybrid detection quality across recent runs">
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={data?.timeline ?? []} margin={{ left: -10, right: 8 }}>
                <CartesianGrid stroke="#1e3047" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: "#8ba3bd", fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: "#8ba3bd", fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={chartTooltipStyle} />
                <Legend iconType="circle" />
                <Line type="monotone" dataKey="recall" stroke="#34d399" strokeWidth={2} dot={false} />
                <Line type="monotone" dataKey="precision" stroke="#22d3ee" strokeWidth={2} dot={false} />
                <Line type="monotone" dataKey="flagged" stroke="#f59e0b" strokeWidth={2} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </Panel>
      </div>

      <Panel
        title="Recent investigation alerts"
        subtitle="Highest-priority suspicious records from the latest runs"
        right={
          <Link to="/alerts" className="text-xs font-semibold text-accent hover:underline">
            View all alerts
          </Link>
        }
      >
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr className="border-b border-line/70">
                <th className="th">Priority</th>
                <th className="th">Source</th>
                <th className="th">Destination</th>
                <th className="th">Category</th>
                <th className="th">Risk score</th>
                <th className="th">Anomaly</th>
                <th className="th">Status</th>
                <th className="th">Created</th>
              </tr>
            </thead>
            <tbody>
              {(data?.recent_alerts ?? []).map((alert) => (
                <tr key={alert.id} className="border-b border-line/40 last:border-0">
                  <td className="td">
                    <PriorityBadge priority={alert.priority} />
                  </td>
                  <td className="td font-mono text-xs">{alert.src_ip}</td>
                  <td className="td font-mono text-xs">{alert.dst_ip}</td>
                  <td className="td">
                    <Badge tone={alert.attack_cat === "Unseen / unusual behaviour" ? "violet" : "slate"}>
                      {alert.attack_cat}
                    </Badge>
                  </td>
                  <td className="td">{pct(alert.score)}</td>
                  <td className="td">{alert.anomaly_score.toFixed(2)}</td>
                  <td className="td capitalize">{alert.status}</td>
                  <td className="td text-xs text-muted">{formatDate(alert.created_at)}</td>
                </tr>
              ))}
              {!data?.recent_alerts?.length && (
                <tr>
                  <td className="td text-muted" colSpan={8}>
                    No alerts recorded yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
