import { useEffect, useState } from "react";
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
import { ArrowLeftRight, FlaskConical } from "lucide-react";
import { api, errorMessage, type CrossEvalResult } from "../api";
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
} from "../components/ui";
import type { Dataset } from "../types";

export default function Performance() {
  const { report, loading } = useAnalysis();
  const [datasets, setDatasets] = useState<Dataset[]>([]);
  const [trainId, setTrainId] = useState<number | "">("");
  const [testId, setTestId] = useState<number | "">("");
  const [model, setModel] = useState("random_forest");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [cross, setCross] = useState<CrossEvalResult | null>(null);

  useEffect(() => {
    api
      .datasets()
      .then((items) => {
        setDatasets(items);
        if (items.length > 0) setTrainId(items[0].id);
        if (items.length > 1) setTestId(items[1].id);
      })
      .catch((err) => setError(errorMessage(err)));
  }, []);

  const runCross = async () => {
    if (!trainId || !testId) return;
    setRunning(true);
    setError(null);
    try {
      setCross(
        await api.crossEvaluate({
          train_dataset_id: Number(trainId),
          test_dataset_id: Number(testId),
          model_name: model,
        }),
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setRunning(false);
    }
  };

  const chartData = (report?.comparison ?? []).map((item) => ({
    name: item.name,
    accuracy: Number((item.accuracy * 100).toFixed(1)),
    precision: Number((item.precision * 100).toFixed(1)),
    recall: Number((item.recall * 100).toFixed(1)),
    f1: Number((item.f1 * 100).toFixed(1)),
  }));

  if (loading && !report) return <Spinner />;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Model Performance"
        subtitle="Baseline comparison, unknown-attack experiment and cross-dataset evaluation. Real datasets must be uploaded for research-grade numbers."
      />

      {error && <ErrorBox message={error} />}

      {!report ? (
        <EmptyState
          title="No analysis yet"
          message="Run an analysis to see model performance."
          action={
            <Link className="btn-primary" to="/detection">
              Run analysis
            </Link>
          }
        />
      ) : (
        <>
          <Panel title="Baseline comparison" subtitle={report.dataset.rows + " records · 25% held-out test split"}>
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className="border-b border-line/70">
                    <th className="th">Model</th>
                    <th className="th">Accuracy</th>
                    <th className="th">Precision</th>
                    <th className="th">Recall</th>
                    <th className="th">Macro F1</th>
                    <th className="th">ROC-AUC</th>
                    <th className="th">PR-AUC</th>
                    <th className="th">FPR</th>
                    <th className="th">Train time</th>
                  </tr>
                </thead>
                <tbody>
                  {report.comparison.map((item) => (
                    <tr key={item.key} className="border-b border-line/40 last:border-0">
                      <td className="td">
                        {item.name}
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
                      <td className="td">{pct(item.pr_auc)}</td>
                      <td className="td">{pct(item.false_positive_rate)}</td>
                      <td className="td">{item.train_seconds.toFixed(2)} s</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>

          <div className="grid gap-4 xl:grid-cols-2">
            <Panel title="Accuracy and F1" subtitle="All models on the same split">
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData} margin={{ left: -10 }}>
                    <CartesianGrid stroke="#1e3047" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="name" tick={{ fill: "#8ba3bd", fontSize: 10 }} axisLine={false} tickLine={false} />
                    <YAxis domain={[0, 100]} tick={{ fill: "#8ba3bd", fontSize: 10 }} axisLine={false} tickLine={false} />
                    <Tooltip contentStyle={chartTooltipStyle} />
                    <Legend iconType="circle" />
                    <Bar dataKey="accuracy" fill="#22d3ee" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="f1" fill="#34d399" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Panel>

            <Panel title="Unknown-attack experiment" subtitle="Supervised model trained without one attack category">
              {report.unseen_attack?.held_out_category ? (
                <div className="space-y-4">
                  <div className="flex items-center justify-between rounded-xl border border-line/60 bg-panel2/40 p-3">
                    <span className="text-sm">{report.unseen_attack.held_out_category}</span>
                    <Badge tone="violet">held out</Badge>
                  </div>
                  <div className="space-y-3 text-sm">
                    <div>
                      <div className="mb-1 flex justify-between text-xs text-muted">
                        <span>Anomaly detection rate</span>
                        <span>{pct(report.unseen_attack.anomaly_detection_rate)}</span>
                      </div>
                      <div className="h-2 rounded-full bg-panel2">
                        <div
                          className="h-2 rounded-full bg-amber-400"
                          style={{ width: `${(report.unseen_attack.anomaly_detection_rate ?? 0) * 100}%` }}
                        />
                      </div>
                    </div>
                    <div>
                      <div className="mb-1 flex justify-between text-xs text-muted">
                        <span>Supervised detection rate</span>
                        <span>{pct(report.unseen_attack.supervised_detection_rate)}</span>
                      </div>
                      <div className="h-2 rounded-full bg-panel2">
                        <div
                          className="h-2 rounded-full bg-cyan-400"
                          style={{ width: `${(report.unseen_attack.supervised_detection_rate ?? 0) * 100}%` }}
                        />
                      </div>
                    </div>
                  </div>
                  <p className="text-xs text-muted">
                    {num(report.unseen_attack.records)} records of the unseen category were tested.
                  </p>
                </div>
              ) : (
                <p className="py-16 text-center text-sm text-muted">Not enough attack categories.</p>
              )}
            </Panel>
          </div>
        </>
      )}

      <Panel
        title="Cross-dataset evaluation"
        subtitle="Train on one dataset and test on another with the shared feature space"
        right={
          <button className="btn-primary" onClick={runCross} disabled={running || !trainId || !testId}>
            <ArrowLeftRight className="h-4 w-4" /> {running ? "Running…" : "Run cross evaluation"}
          </button>
        }
      >
        <div className="grid gap-3 md:grid-cols-3">
          <div>
            <label className="label mb-1.5 block">Train on</label>
            <select className="input" value={trainId} onChange={(e) => setTrainId(Number(e.target.value))}>
              {datasets.map((dataset) => (
                <option key={dataset.id} value={dataset.id}>
                  {dataset.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="label mb-1.5 block">Test on</label>
            <select className="input" value={testId} onChange={(e) => setTestId(Number(e.target.value))}>
              {datasets.map((dataset) => (
                <option key={dataset.id} value={dataset.id}>
                  {dataset.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="label mb-1.5 block">Model</label>
            <select className="input" value={model} onChange={(e) => setModel(e.target.value)}>
              <option value="random_forest">Random Forest</option>
              <option value="xgboost">XGBoost</option>
              <option value="decision_tree">Decision Tree</option>
              <option value="logistic_regression">Logistic Regression</option>
            </select>
          </div>
        </div>

        {running && <Spinner label="Training on the source dataset and scoring the target dataset…" />}

        {cross && (
          <div className="mt-4 rounded-xl border border-line/60 bg-panel2/30 p-4">
            <div className="mb-3 flex flex-wrap items-center gap-2 text-sm">
              <FlaskConical className="h-4 w-4 text-accent" />
              <span className="font-semibold">{cross.report.train_dataset?.name}</span>
              <ArrowLeftRight className="h-3.5 w-3.5 text-muted" />
              <span className="font-semibold">{cross.report.test_dataset?.name}</span>
              <Badge tone="cyan">analysis #{cross.analysis_id}</Badge>
            </div>
            <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
              {cross.report.supervised &&
                (
                  [
                    ["Accuracy", cross.report.supervised.accuracy],
                    ["Precision", cross.report.supervised.precision],
                    ["Recall", cross.report.supervised.recall],
                    ["F1", cross.report.supervised.f1],
                    ["ROC-AUC", cross.report.supervised.roc_auc],
                    ["FPR", cross.report.supervised.false_positive_rate],
                  ] as [string, number][]
                ).map(([label, value]) => (
                  <div key={label} className="rounded-lg border border-line/60 bg-panel p-3 text-center">
                    <p className="label">{label}</p>
                    <p className="mt-1 text-lg font-semibold">{pct(value)}</p>
                  </div>
                ))}
            </div>
            <p className="mt-3 text-xs text-muted">
              Anomaly-only recall on the target dataset:{" "}
              {pct(
                (cross.report.anomaly as unknown as { recall?: number; metrics?: { recall?: number } })
                  ?.metrics?.recall ??
                  (cross.report.anomaly as unknown as { recall?: number })?.recall,
              )}
              . A large drop between datasets shows domain shift — the central research question of this
              project.
            </p>
          </div>
        )}
      </Panel>
    </div>
  );
}
