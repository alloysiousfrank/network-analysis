import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Radar, Sparkles } from "lucide-react";
import { useAnalysis } from "../context/AnalysisContext";
import {
  Badge,
  chartTooltipStyle,
  EmptyState,
  num,
  PageHeader,
  Panel,
  pct,
  Spinner,
  StatCard,
} from "../components/ui";

export default function Anomalies() {
  const { report, loading } = useAnalysis();

  if (loading && !report) return <Spinner />;
  if (!report)
    return (
      <EmptyState
        title="No analysis selected"
        message="Run an analysis first to inspect unknown anomalies."
        action={
          <Link className="btn-primary" to="/detection">
            Run analysis
          </Link>
        }
      />
    );

  const anomalies = report.alerts.filter((alert) => alert.score < 0.5);
  const scoreData = report.score_distribution ?? [];
  const unseen = report.unseen_attack;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Unknown Anomaly Detection"
        subtitle="Isolation Forest learns normal behaviour and ranks unusual traffic. An anomaly is an investigation lead, not a confirmed cyberattack."
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Anomaly threshold"
          value={report.anomaly.threshold.toFixed(2)}
          hint="Percentile against normal training traffic"
          icon={<Radar className="h-5 w-5" />}
        />
        <StatCard
          label="Unusual records"
          value={num(report.anomaly.flagged)}
          hint={`of ${num(report.dataset.test_rows)} test records`}
          tone="warning"
        />
        <StatCard
          label="Anomaly precision"
          value={pct(report.anomaly.metrics.precision)}
          hint={`${pct(report.anomaly.metrics.recall)} recall`}
          tone="danger"
        />
        <StatCard
          label="Unseen-only alerts"
          value={num(anomalies.length)}
          hint="Supervised model did not flag these"
          tone="success"
        />
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Anomaly score distribution" subtitle="Test records grouped by score and ground truth">
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={scoreData} margin={{ left: -12 }}>
                <CartesianGrid stroke="#1e3047" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="bin" tick={{ fill: "#8ba3bd", fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: "#8ba3bd", fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={chartTooltipStyle} />
                <Legend iconType="circle" />
                <Bar dataKey="normal" stackId="a" fill="#22d3ee" radius={[0, 0, 0, 0]} />
                <Bar dataKey="attack" stackId="a" fill="#f43f5e" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
          <p className="mt-3 text-xs text-muted">
            The threshold line is at {report.anomaly.threshold.toFixed(2)}. Records to the right of it are
            flagged for investigation.
          </p>
        </Panel>

        <Panel title="Unseen-attack experiment" subtitle="Hold out one attack category from supervised training">
          {unseen?.held_out_category ? (
            <div className="space-y-4">
              <div className="rounded-xl border border-violet-500/30 bg-violet-500/10 p-4">
                <p className="label text-violet-300">Held-out category</p>
                <p className="mt-1 text-lg font-semibold">{unseen.held_out_category}</p>
                <p className="mt-1 text-xs text-muted">
                  {num(unseen.records)} test records · never seen by the supervised model
                </p>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="rounded-xl border border-line/60 bg-panel2/40 p-4">
                  <p className="label">Anomaly detection rate</p>
                  <p className="mt-1 text-2xl font-bold text-amber-300">
                    {pct(unseen.anomaly_detection_rate)}
                  </p>
                </div>
                <div className="rounded-xl border border-line/60 bg-panel2/40 p-4">
                  <p className="label">Supervised detection rate</p>
                  <p className="mt-1 text-2xl font-bold text-cyan-300">
                    {pct(unseen.supervised_detection_rate)}
                  </p>
                </div>
              </div>
              <p className="text-xs text-muted">
                The anomaly detector can surface attack types that the classifier has never seen. Results
                depend on how strongly the unseen behaviour differs from normal traffic.
              </p>
            </div>
          ) : (
            <p className="py-16 text-center text-sm text-muted">
              The experiment needs at least two attack categories with enough records.
            </p>
          )}
        </Panel>
      </div>

      <Panel
        title="Unusual behaviour leads"
        subtitle="High anomaly score, low supervised attack probability"
        right={<Badge tone="violet">{anomalies.length} leads</Badge>}
      >
        {anomalies.length ? (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-line/70">
                  <th className="th">Priority</th>
                  <th className="th">Source</th>
                  <th className="th">Destination</th>
                  <th className="th">Anomaly score</th>
                  <th className="th">Attack probability</th>
                  <th className="th">Reason</th>
                  <th className="th">Record</th>
                </tr>
              </thead>
              <tbody>
                {anomalies.slice(0, 40).map((alert) => (
                  <tr key={`${alert.record_index}-${alert.src_ip}`} className="border-b border-line/40 last:border-0">
                    <td className="td">
                      <Badge tone="violet">{alert.priority}</Badge>
                    </td>
                    <td className="td font-mono text-xs">{alert.src_ip}</td>
                    <td className="td font-mono text-xs">{alert.dst_ip}</td>
                    <td className="td">{alert.anomaly_score.toFixed(3)}</td>
                    <td className="td">{pct(alert.score, 2)}</td>
                    <td className="td max-w-md truncate text-xs text-muted">{alert.reason}</td>
                    <td className="td">
                      <Link className="text-xs font-semibold text-accent hover:underline" to="/explain">
                        #{alert.record_index}
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="py-10 text-center text-sm text-muted">
            No anomaly-only leads above the current threshold.
          </p>
        )}
      </Panel>
    </div>
  );
}
