import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Cpu, Play, ShieldCheck } from "lucide-react";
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
  Spinner,
  StatCard,
} from "../components/ui";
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
import type { BinaryMetrics, Dataset } from "../types";

const MODELS = [
  { value: "random_forest", label: "Random Forest (recommended)" },
  { value: "xgboost", label: "XGBoost" },
  { value: "decision_tree", label: "Decision Tree" },
  { value: "logistic_regression", label: "Logistic Regression" },
];

function ConfusionTable({ metrics, title }: { metrics: BinaryMetrics; title: string }) {
  const [tn, fp] = metrics.confusion_matrix.matrix[0];
  const [fn, tp] = metrics.confusion_matrix.matrix[1];
  return (
    <div>
      <p className="mb-2 text-xs font-semibold text-muted">{title}</p>
      <div className="grid grid-cols-3 gap-1.5 text-center text-xs">
        <div />
        <div className="py-1 font-semibold text-muted">Pred. normal</div>
        <div className="py-1 font-semibold text-muted">Pred. attack</div>
        <div className="py-2 font-semibold text-muted">Normal</div>
        <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/10 p-2">
          <p className="font-mono text-base font-semibold text-emerald-300">{num(tn)}</p>
          <p className="text-[10px] text-muted">TN</p>
        </div>
        <div className="rounded-lg border border-amber-500/20 bg-amber-500/10 p-2">
          <p className="font-mono text-base font-semibold text-amber-300">{num(fp)}</p>
          <p className="text-[10px] text-muted">FP</p>
        </div>
        <div className="py-2 font-semibold text-muted">Attack</div>
        <div className="rounded-lg border border-rose-500/20 bg-rose-500/10 p-2">
          <p className="font-mono text-base font-semibold text-rose-300">{num(fn)}</p>
          <p className="text-[10px] text-muted">FN</p>
        </div>
        <div className="rounded-lg border border-cyan-500/20 bg-cyan-500/10 p-2">
          <p className="font-mono text-base font-semibold text-cyan-300">{num(tp)}</p>
          <p className="text-[10px] text-muted">TP</p>
        </div>
      </div>
    </div>
  );
}

export default function Detection() {
  const { report, refresh, selectAnalysis, loading } = useAnalysis();
  const [datasets, setDatasets] = useState<Dataset[]>([]);
  const [searchParams] = useSearchParams();
  const [datasetId, setDatasetId] = useState<number | "">("");
  const [model, setModel] = useState("random_forest");
  const [testSize, setTestSize] = useState(0.25);
  const [threshold, setThreshold] = useState(0.95);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .datasets()
      .then((items) => {
        setDatasets(items);
        const requested = Number(searchParams.get("dataset"));
        if (requested && items.some((item) => item.id === requested)) setDatasetId(requested);
        else if (items.length) setDatasetId(items[0].id);
      })
      .catch((err) => setError(errorMessage(err)));
  }, [searchParams]);

  const run = async () => {
    if (!datasetId) return;
    setRunning(true);
    setError(null);
    try {
      const analysis = await api.runAnalysis({
        dataset_id: Number(datasetId),
        model_name: model,
        test_size: testSize,
        anomaly_threshold: threshold,
      });
      await refresh();
      selectAnalysis(analysis.id);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setRunning(false);
    }
  };

  const modelChart = useMemo(
    () =>
      (report?.comparison ?? []).map((item) => ({
        name: item.name,
        precision: Number((item.precision * 100).toFixed(1)),
        recall: Number((item.recall * 100).toFixed(1)),
        f1: Number((item.f1 * 100).toFixed(1)),
        roc: Number((item.roc_auc * 100).toFixed(1)),
      })),
    [report],
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title="Known Attack Detection"
        subtitle="Train supervised classifiers on labelled traffic, then combine them with the anomaly detector in the hybrid engine."
      />

      <Panel title="Run detection" subtitle="All four baseline models are trained for comparison; the selected model drives the hybrid result.">
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-5">
          <div>
            <label className="label mb-1.5 block">Dataset</label>
            <select
              className="input"
              value={datasetId}
              onChange={(event) => setDatasetId(Number(event.target.value))}
            >
              {datasets.map((dataset) => (
                <option key={dataset.id} value={dataset.id}>
                  {dataset.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="label mb-1.5 block">Supervised model</label>
            <select className="input" value={model} onChange={(event) => setModel(event.target.value)}>
              {MODELS.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="label mb-1.5 block">Test split · {Math.round(testSize * 100)}%</label>
            <input
              type="range"
              min={0.15}
              max={0.4}
              step={0.05}
              value={testSize}
              onChange={(event) => setTestSize(Number(event.target.value))}
              className="w-full accent-cyan-400"
            />
          </div>
          <div>
            <label className="label mb-1.5 block">Anomaly threshold · {threshold.toFixed(2)}</label>
            <input
              type="range"
              min={0.5}
              max={0.99}
              step={0.01}
              value={threshold}
              onChange={(event) => setThreshold(Number(event.target.value))}
              className="w-full accent-cyan-400"
            />
          </div>
          <div className="flex items-end">
            <button className="btn-primary w-full" onClick={run} disabled={running || !datasetId}>
              <Play className="h-4 w-4" /> {running ? "Analysing…" : "Run analysis"}
            </button>
          </div>
        </div>
        <p className="mt-3 text-xs text-muted">
          A higher anomaly threshold reduces false positives. The anomaly score is the percentile of a
          record against normal training traffic.
        </p>
      </Panel>

      {error && <ErrorBox message={error} />}

      {running && (
        <Panel>
          <Spinner label="Training models, scoring anomalies, computing SHAP values and building the graph…" />
        </Panel>
      )}

      {!running && loading && !report && <Spinner />}

      {!running && !report && (
        <EmptyState
          title="No analysis selected"
          message="Pick a dataset above and run the detection engine."
        />
      )}

      {report && !running && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard
              label="Supervised recall"
              value={pct(report.hybrid.metrics.recall)}
              hint={`${report.active_model_label} · ${pct(report.hybrid.metrics.precision)} precision`}
              icon={<ShieldCheck className="h-5 w-5" />}
              tone="success"
            />
            <StatCard
              label="Hybrid flagged"
              value={num(report.hybrid.flagged)}
              hint={`${pct(report.hybrid.metrics.false_positive_rate)} false-positive rate`}
              icon={<Cpu className="h-5 w-5" />}
            />
            <StatCard
              label="Anomaly-only recall"
              value={pct(report.anomaly.metrics.recall)}
              hint={`${num(report.anomaly.flagged)} unusual records`}
              tone="warning"
            />
            <StatCard
              label="Detection time"
              value={`${report.timings.total_seconds.toFixed(1)} s`}
              hint={`${num(report.timings.throughput_rows_per_second)} rows/s`}
            />
          </div>

          <div className="grid gap-4 xl:grid-cols-3">
            <Panel title="Model comparison" subtitle="Held-out test split">
              <div className="overflow-x-auto">
                <table className="w-full">
                  <thead>
                    <tr className="border-b border-line/70">
                      <th className="th">Model</th>
                      <th className="th">Acc</th>
                      <th className="th">Prec</th>
                      <th className="th">Rec</th>
                      <th className="th">F1</th>
                      <th className="th">ROC</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.comparison.map((item) => (
                      <tr key={item.key} className="border-b border-line/40 last:border-0">
                        <td className="td">
                          <span className="font-medium">{item.name}</span>
                          {item.key === report.active_model && (
                            <span className="ml-2">
                              <Badge tone="cyan">active</Badge>
                            </span>
                          )}
                        </td>
                        <td className="td">{pct(item.accuracy)}</td>
                        <td className="td">{pct(item.precision)}</td>
                        <td className="td">{pct(item.recall)}</td>
                        <td className="td">{pct(item.f1)}</td>
                        <td className="td">{pct(item.roc_auc)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="mt-3 text-xs text-muted">
                Macro PR-AUC for the active model: {pct(report.hybrid.metrics.pr_auc)} · ROC-AUC:{" "}
                {pct(report.hybrid.metrics.roc_auc)}
              </p>
            </Panel>

            <Panel title="Confusion matrices" subtitle="Ground truth versus prediction">
              <div className="grid gap-5 sm:grid-cols-2">
                <ConfusionTable metrics={report.hybrid.metrics} title={`Hybrid · ${report.active_model_label}`} />
                <ConfusionTable metrics={report.anomaly.metrics} title="Anomaly-only · Isolation Forest" />
              </div>
            </Panel>

            <Panel title="Hybrid decision logic" subtitle="How known attacks and anomalies combine">
              <div className="space-y-3 text-sm">
                <div className="rounded-xl border border-line/60 bg-panel2/50 p-3">
                  <p className="font-semibold text-accent">Known attack</p>
                  <p className="text-xs text-muted">
                    Supervised probability ≥ 0.50. The attack category is assigned by the multi-class
                    classifier.
                  </p>
                </div>
                <div className="rounded-xl border border-line/60 bg-panel2/50 p-3">
                  <p className="font-semibold text-violet-300">Unknown anomaly</p>
                  <p className="text-xs text-muted">
                    Isolation score above {report.anomaly.threshold.toFixed(2)}. Flagged as unusual behaviour,
                    not a confirmed attack.
                  </p>
                </div>
                <div className="grid grid-cols-2 gap-2 text-center text-xs">
                  <div className="rounded-lg bg-panel2 p-2">
                    <p className="text-muted">Supervised attacks</p>
                    <p className="font-semibold">{num(report.hybrid.metrics.support.attack)}</p>
                  </div>
                  <div className="rounded-lg bg-panel2 p-2">
                    <p className="text-muted">Agreements</p>
                    <p className="font-semibold">{num(report.hybrid.agreement)}</p>
                  </div>
                </div>
              </div>
            </Panel>
          </div>

          <div className="grid gap-4 xl:grid-cols-2">
            <Panel title="Precision / recall by model" subtitle="Percentage on the test split">
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={modelChart} margin={{ left: -8 }}>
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

            <Panel
              title="Attack category classification"
              subtitle={`Attack-only Random Forest · accuracy ${pct(report.category_model.accuracy)} · macro F1 ${pct(report.category_model.macro_f1)}`}
            >
              {report.category_model.labels.length ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-line/70">
                        <th className="th">Category</th>
                        <th className="th">Test attacks</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.category_model.labels.map((label, index) => (
                        <tr key={label} className="border-b border-line/40 last:border-0">
                          <td className="td">{label}</td>
                          <td className="td">
                            {num(
                              report.category_model.confusion_matrix.reduce(
                                (sum, row) => sum + (row[index] ?? 0),
                                0,
                              ),
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-sm text-muted">Not enough attack categories to train the classifier.</p>
              )}
            </Panel>
          </div>

          <Panel title="Processing and reproducibility" subtitle="Measured on this machine">
            <div className="grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-xl border border-line/60 bg-panel2/40 p-3">
                <p className="label">Total pipeline</p>
                <p className="mt-1 text-lg font-semibold">{report.timings.total_seconds.toFixed(2)} s</p>
              </div>
              <div className="rounded-xl border border-line/60 bg-panel2/40 p-3">
                <p className="label">Active model training</p>
                <p className="mt-1 text-lg font-semibold">{report.timings.model_train_seconds.toFixed(2)} s</p>
              </div>
              <div className="rounded-xl border border-line/60 bg-panel2/40 p-3">
                <p className="label">Rows per second</p>
                <p className="mt-1 text-lg font-semibold">{num(report.timings.throughput_rows_per_second)}</p>
              </div>
              <div className="rounded-xl border border-line/60 bg-panel2/40 p-3">
                <p className="label">Random state</p>
                <p className="mt-1 text-lg font-semibold">{report.reproducibility.random_state}</p>
              </div>
            </div>
          </Panel>
        </>
      )}
    </div>
  );
}
