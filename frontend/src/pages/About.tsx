import { Link } from "react-router-dom";
import {
  BrainCircuit,
  GitBranch,
  Layers,
  Radio,
  ShieldCheck,
  Sparkles,
  Workflow,
} from "lucide-react";
import { Badge, PageHeader, Panel } from "../components/ui";

const STACK = [
  {
    layer: "Data processing",
    tools: "Python 3.11, pandas, NumPy, SciPy, scikit-learn",
    why: "Fast table operations, statistics and preprocessing on CSV network flows. scikit-learn gives leakage-safe pipelines for imputing, encoding and scaling.",
  },
  {
    layer: "Known-attack models",
    tools: "Logistic Regression, Decision Tree, Random Forest, XGBoost",
    why: "Four baselines answer the research question fairly. Random Forest is the default because it handles mixed features well. XGBoost adds gradient boosting for comparison.",
  },
  {
    layer: "Unknown-anomaly model",
    tools: "Isolation Forest",
    why: "It learns normal traffic only. It can flag a behaviour that no labelled attack category covers. It is cheap, unsupervised and works without attack labels.",
  },
  {
    layer: "Explainability",
    tools: "SHAP TreeExplainer",
    why: "SHAP shows the contribution of each feature to one prediction. It turns a score into evidence an analyst can check.",
  },
  {
    layer: "Graph analysis",
    tools: "NetworkX, React Flow",
    why: "NetworkX computes degree and density. React Flow draws the device topology so a human can see repeated or suspicious communication.",
  },
  {
    layer: "Live capture",
    tools: "Zeek conn.log, upload or tail agent",
    why: "Zeek is free, open source and writes structured connection logs. The same canonical feature schema is reused, so live and offline scores are comparable. Only real captured flows are scored.",
  },
  {
    layer: "Backend",
    tools: "FastAPI, Pydantic, SQLAlchemy, Uvicorn",
    why: "FastAPI gives typed REST endpoints and automatic OpenAPI docs. Pydantic validates every request. SQLAlchemy keeps SQLite for development and PostgreSQL for production.",
  },
  {
    layer: "Database",
    tools: "PostgreSQL 16 (SQLite in development)",
    why: "Analysis reports, alerts, feedback, live events and trained model bundles survive restarts. Indexes keep the alert queue fast.",
  },
  {
    layer: "Frontend",
    tools: "React 18, TypeScript, Vite, Tailwind CSS, Recharts",
    why: "TypeScript catches API contract errors. Vite builds fast. Tailwind keeps the dark security dashboard consistent. Recharts draws the metrics.",
  },
  {
    layer: "Testing and delivery",
    tools: "pytest, HTTPX, Vitest, Docker, GitHub Actions, Render, Vercel",
    why: "Tests protect the API and pipeline. Docker reproduces the runtime. CI checks every push. Render hosts the API and database. Vercel hosts the dashboard.",
  },
];

const UNIQUE = [
  {
    title: "Hybrid known + unknown detection",
    body: "The same record is scored by a supervised classifier and an Isolation Forest. The decision policy is explicit, configurable and evaluated on the same test split, so the combination is measured, not assumed.",
    icon: Layers,
  },
  {
    title: "Plain-language evidence",
    body: "Each alert carries the three features that differ most from normal traffic, with values and baseline means. SHAP adds global and per-record contributions.",
    icon: Sparkles,
  },
  {
    title: "Incident correlation",
    body: "Real Zeek alerts from one source IP are grouped into one incident with a risk score, attack categories and MITRE techniques. Dataset files without IP columns show no incident instead of a made-up host.",
    icon: Workflow,
  },
  {
    title: "Analyst feedback loop",
    body: "Every alert can be marked confirmed or false positive. The system reports precision on reviewed alerts and false positives by category: real operational quality, not only test-set accuracy.",
    icon: ShieldCheck,
  },
  {
    title: "Behavioural drift monitoring",
    body: "Population Stability Index compares live flows with the training distribution. When traffic shifts, the dashboard says so. This is a safety check that most student IDS projects omit.",
    icon: Radio,
  },
  {
    title: "Cross-dataset research",
    body: "Train on UNSW-NB15 and test on CICIDS2017 in either direction. The resulting drop measures domain shift, the central research question of this project.",
    icon: GitBranch,
  },
];

export default function About() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="How NetSentry AI Works"
        subtitle="A short, plain explanation of the pipeline, the technology and the design choices."
        actions={
          <Link className="btn-primary" to="/detection">
            Run an analysis
          </Link>
        }
      />

      <Panel title="The pipeline in eight steps" subtitle="What happens from a CSV or a live flow to an alert">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
          {[
            ["1. Intake", "Read a real UNSW-NB15/CICIDS2017 CSV or a Zeek flow and map column names onto the 19 shared features."],
            ["2. Clean", "Drop duplicates, replace invalid numbers, impute missing values, encode categories and scale numerics."],
            ["3. Split", "Stratified train/test split. The preprocessor fits on training rows only, which prevents data leakage."],
            ["4. Learn", "Train four supervised models, plus a multi-class attack-category model."],
            ["5. Detect unusual", "Train Isolation Forest on normal training traffic only. Convert its score to a percentile."],
            ["6. Combine", "Known attack OR unusual behaviour raises an alert. Priority depends on probability, anomaly and agreement."],
            ["7. Explain", "SHAP values and deviation evidence answer one question: why was this record flagged?"],
            ["8. Store and show", "Save the report, alerts, graph and model bundle. Serve them to the dashboard and reports."],
          ].map(([title, body]) => (
            <div key={title} className="rounded-xl border border-line/60 bg-panel2/40 p-4">
              <p className="text-sm font-semibold text-accent">{title}</p>
              <p className="mt-1.5 text-xs leading-relaxed text-muted">{body}</p>
            </div>
          ))}
        </div>
      </Panel>

      <Panel title="Why the detection works" subtitle="The logic, in one place">
        <div className="grid gap-4 lg:grid-cols-3">
          <div className="rounded-xl border border-line/60 bg-panel2/40 p-4">
            <BrainCircuit className="mb-2 h-5 w-5 text-accent" />
            <p className="font-semibold">Known attacks are learned</p>
            <p className="mt-1 text-xs text-muted">
              The supervised model learns the feature patterns of labelled attacks. A high probability means
              the record is close to those patterns.
            </p>
          </div>
          <div className="rounded-xl border border-line/60 bg-panel2/40 p-4">
            <Radio className="mb-2 h-5 w-5 text-violet-300" />
            <p className="font-semibold">Unknown behaviour is measured</p>
            <p className="mt-1 text-xs text-muted">
              Isolation Forest isolates records that differ from normal traffic. The score is a percentile
              against normal training data, so a threshold has a clear meaning.
            </p>
          </div>
          <div className="rounded-xl border border-line/60 bg-panel2/40 p-4">
            <ShieldCheck className="mb-2 h-5 w-5 text-emerald-300" />
            <p className="font-semibold">A human stays in control</p>
            <p className="mt-1 text-xs text-muted">
              An anomaly is a lead, never proof. Analysts confirm or reject alerts. The feedback is stored and
              reported, so quality is measured in use.
            </p>
          </div>
        </div>
        <div className="mt-4 rounded-xl border border-line/60 bg-panel p-4 font-mono text-xs text-muted">
          alert = (attack probability ≥ 0.50) OR (anomaly percentile ≥ threshold)
          <br />
          priority: ≥ 0.90 critical · ≥ 0.70 high · ≥ 0.50 medium · anomaly only low
        </div>
      </Panel>

      <Panel title="Technology stack and why each part is used" subtitle="Every tool has a job">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr className="border-b border-line/70">
                <th className="th">Layer</th>
                <th className="th">Tools</th>
                <th className="th">Why this choice</th>
              </tr>
            </thead>
            <tbody>
              {STACK.map((row) => (
                <tr key={row.layer} className="border-b border-line/40 last:border-0">
                  <td className="td align-top font-medium">{row.layer}</td>
                  <td className="td align-top text-xs text-muted">{row.tools}</td>
                  <td className="td whitespace-normal align-top text-xs text-muted">{row.why}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <div>
        <h2 className="mb-3 text-lg font-semibold">What makes this project different</h2>
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {UNIQUE.map(({ title, body, icon: Icon }) => (
            <div key={title} className="card-pad">
              <Icon className="mb-2 h-5 w-5 text-accent" />
              <p className="font-semibold">{title}</p>
              <p className="mt-1 text-xs leading-relaxed text-muted">{body}</p>
            </div>
          ))}
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="How to use it" subtitle="Dataset analysis">
          <ol className="space-y-2 text-sm text-muted">
            <li>1. Open <span className="text-ink">Dataset Analysis</span> and upload a real UNSW-NB15 or CICIDS2017 CSV.</li>
            <li>2. Open <span className="text-ink">Threat Detection</span>, pick a model and threshold, then run.</li>
            <li>3. Read the metrics, confusion matrix and attack categories.</li>
            <li>4. Review alerts, group incidents, and record feedback.</li>
            <li>5. Export the CSV and JSON reports for the report or paper.</li>
          </ol>
        </Panel>
        <Panel title="How to use it" subtitle="Live monitoring">
          <ol className="space-y-2 text-sm text-muted">
            <li>1. Run an analysis first. Live scoring reuses its model.</li>
            <li>2. Install Zeek on an authorised test host and capture real traffic.</li>
            <li>3. Open <span className="text-ink">Live Monitoring</span>, upload the conn.log or start the tail agent.</li>
            <li>4. Watch the risk stream, drift card and event table.</li>
            <li>5. Confirm or reject alerts. Use the feedback summary to judge quality.</li>
          </ol>
        </Panel>
      </div>

      <Panel title="Production practices" subtitle="Real data, real limits, no synthetic fill">
        <div className="grid gap-2 text-xs text-muted sm:grid-cols-2 xl:grid-cols-4">
          {[
            "Typed API contracts with Pydantic",
            "PostgreSQL persistence with indexes",
            "Model bundles stored in the database",
            "Leakage-safe preprocessing pipeline",
            "Docker image with a health check",
            "Automatic tests in GitHub Actions",
            "Analyst feedback and audit notes",
            "Drift monitoring for live traffic",
            "CORS restricted to the dashboard",
            "Reproducible seeds and reports",
            "CSV and JSON research exports",
            "Clear ethics and capture limits",
          ].map((item) => (
            <div key={item} className="rounded-lg border border-line/60 bg-panel2/40 px-3 py-2">
              {item}
            </div>
          ))}
        </div>
      </Panel>

      <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
        <Badge tone="violet">Anomalies are leads</Badge>
        <Badge tone="amber">Only capture authorised networks</Badge>
        <Badge tone="cyan">Real UNSW-NB15 and CICIDS2017 data only</Badge>
        <span>Full technical detail is in docs/ARCHITECTURE.md.</span>
      </div>
    </div>
  );
}
