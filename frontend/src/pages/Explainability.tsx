import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { BrainCircuit, Info } from "lucide-react";
import { useAnalysis } from "../context/AnalysisContext";
import {
  Badge,
  chartTooltipStyle,
  EmptyState,
  ErrorBox,
  PageHeader,
  Panel,
  pct,
  Spinner,
  StatCard,
} from "../components/ui";
import { prettyFeature } from "../lib/format";

export default function Explainability() {
  const { report, loading, error } = useAnalysis();
  const [recordIndex, setRecordIndex] = useState(0);

  useEffect(() => {
    setRecordIndex(0);
  }, [report?.active_model]);

  const records = report?.explanation.records ?? [];
  const record = records[recordIndex];

  const globalData = useMemo(
    () =>
      (report?.explanation.global_importance ?? [])
        .slice(0, 12)
        .map((item) => ({ name: prettyFeature(item.feature), importance: Number(item.importance.toFixed(4)) }))
        .reverse(),
    [report],
  );

  const contributionData = useMemo(
    () =>
      (record?.contributions ?? [])
        .map((item) => ({
          name: prettyFeature(item.feature),
          contribution: Number(item.contribution.toFixed(4)),
          direction: item.direction,
          value: item.value,
        }))
        .sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution))
        .reverse(),
    [record],
  );

  if (loading && !report) return <Spinner />;
  if (error) return <ErrorBox message={error} />;
  if (!report)
    return (
      <EmptyState
        title="No analysis selected"
        message="Run an analysis to generate SHAP explanations."
        action={
          <Link className="btn-primary" to="/detection">
            Run analysis
          </Link>
        }
      />
    );

  return (
    <div className="space-y-6">
      <PageHeader
        title="Explainable AI Analysis"
        subtitle="SHAP values show which features pushed a record towards attack or normal. The bar length is the contribution; the color is the direction."
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Explanation method"
          value={report.explanation.method.replace("SHAP ", "")}
          hint="TreeExplainer on the active model"
          icon={<BrainCircuit className="h-5 w-5" />}
        />
        <StatCard label="Explained records" value={records.length} hint="Highest-risk test records" />
        <StatCard
          label="Top global feature"
          value={globalData.length ? globalData[globalData.length - 1].name : "—"}
          hint="Mean absolute SHAP value"
          tone="success"
        />
        <StatCard
          label="Model"
          value={report.active_model_label}
          hint={`${report.dataset.features} shared features`}
        />
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Global feature importance" subtitle="Mean absolute SHAP value across sampled test records">
          {globalData.length ? (
            <div className="h-[420px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={globalData} layout="vertical" margin={{ left: 16, right: 24 }}>
                  <CartesianGrid stroke="#1e3047" strokeDasharray="3 3" horizontal={false} />
                  <XAxis type="number" tick={{ fill: "#8ba3bd", fontSize: 10 }} axisLine={false} tickLine={false} />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={118}
                    tick={{ fill: "#8ba3bd", fontSize: 10 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip contentStyle={chartTooltipStyle} />
                  <Bar dataKey="importance" fill="#22d3ee" radius={[0, 5, 5, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="py-16 text-center text-sm text-muted">SHAP values are not available for this model.</p>
          )}
        </Panel>

        <Panel
          title="Individual record explanation"
          subtitle="Why did the model consider this record suspicious?"
          right={
            records.length > 0 ? (
              <select
                className="input w-auto py-1.5 text-xs"
                value={recordIndex}
                onChange={(event) => setRecordIndex(Number(event.target.value))}
              >
                {records.map((item, index) => (
                  <option key={`${item.record_index}-${index}`} value={index}>
                    Record #{item.record_index} · {pct(item.predicted_probability)}
                  </option>
                ))}
              </select>
            ) : null
          }
        >
          {record ? (
            <div className="space-y-4">
              <div className="grid grid-cols-3 gap-2 text-center">
                <div className="rounded-xl bg-panel2/60 p-3">
                  <p className="label">Record</p>
                  <p className="mt-1 font-mono text-sm font-semibold">#{record.record_index}</p>
                </div>
                <div className="rounded-xl bg-panel2/60 p-3">
                  <p className="label">Attack probability</p>
                  <p className="mt-1 text-sm font-semibold text-rose-300">{pct(record.predicted_probability)}</p>
                </div>
                <div className="rounded-xl bg-panel2/60 p-3">
                  <p className="label">Base value</p>
                  <p className="mt-1 font-mono text-sm font-semibold">{record.expected_value.toFixed(3)}</p>
                </div>
              </div>

              <div className="h-[290px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={contributionData} layout="vertical" margin={{ left: 16, right: 24 }}>
                    <CartesianGrid stroke="#1e3047" strokeDasharray="3 3" horizontal={false} />
                    <XAxis type="number" tick={{ fill: "#8ba3bd", fontSize: 10 }} axisLine={false} tickLine={false} />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={118}
                      tick={{ fill: "#8ba3bd", fontSize: 10 }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <Tooltip contentStyle={chartTooltipStyle} />
                    <Bar dataKey="contribution" radius={[0, 5, 5, 0]}>
                      {contributionData.map((item, index) => (
                        <Cell key={index} fill={item.contribution >= 0 ? "#f43f5e" : "#22d3ee"} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <div className="flex flex-wrap gap-4 text-xs text-muted">
                <span className="flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-sm bg-rose-500" /> increases attack risk
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-sm bg-cyan-400" /> decreases attack risk
                </span>
              </div>
            </div>
          ) : (
            <p className="py-16 text-center text-sm text-muted">No per-record explanations in this report.</p>
          )}
        </Panel>
      </div>

      <Panel title="Model feature importance" subtitle="Impurity-based importance from the active model">
        {report.explanation.model_feature_importance?.length ? (
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {report.explanation.model_feature_importance.slice(0, 12).map((item) => (
              <div
                key={item.feature}
                className="flex items-center justify-between rounded-xl border border-line/60 bg-panel2/40 px-3 py-2.5"
              >
                <span className="text-xs">{prettyFeature(item.feature)}</span>
                <Badge tone="cyan">{item.importance.toFixed(3)}</Badge>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-sm text-muted">
            This model does not expose feature importance. SHAP values above still explain its decisions.
          </p>
        )}
      </Panel>

      <div className="flex items-start gap-2 rounded-xl border border-line/60 bg-panel2/40 p-3 text-xs text-muted">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
        A SHAP value explains the model output, not the ground truth. A positive value means the feature
        pushed the prediction towards attack.
      </div>
    </div>
  );
}
