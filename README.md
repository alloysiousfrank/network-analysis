# NetSentry AI

**An Explainable Hybrid Network Intrusion Detection and Unknown Anomaly Intelligence System Using Cross-Dataset Behavioural Analysis**

NetSentry AI is a full-stack security analytics platform. It trains supervised
models to recognise known attacks, uses Isolation Forest to surface traffic that
does not look normal, combines both detectors into one investigation workflow,
explains every prediction with SHAP, and maps device communication with graph
analysis.

> An anomaly is an **investigation lead**, not a confirmed cyberattack.

**Live deployment**

- Dashboard: <https://network-analysis-project.vercel.app>
- API + Swagger: <https://netsentry-api-xs0x.onrender.com/docs>
- Source: <https://github.com/alloysiousfrank/network-analysis>

Render's free instance sleeps after inactivity. Datasets, model bundles and
alerts are stored in PostgreSQL, so analyses and live monitoring continue after
a restart. The first request after sleep is slow.

![stack](https://img.shields.io/badge/backend-FastAPI-009688)
![stack](https://img.shields.io/badge/frontend-React%20%2B%20TypeScript-3178c6)
![stack](https://img.shields.io/badge/ML-scikit--learn%20%2B%20XGBoost-f7931e)
![stack](https://img.shields.io/badge/XAI-SHAP-8b5cf6)

---

## System architecture

```
Real CSV upload               Zeek conn.log (live)
        │                            │
        ▼                            ▼
        └────────────┬───────────────┘
                     ▼
Validation & canonical feature mapping (UNSW-NB15 / CICIDS2017 → 19 features)
        │
        ▼
Cleaning → encoding → scaling → stratified split (leakage-safe)
        │
        ├──────────────────────────────┐
        ▼                              ▼
Supervised engine                 Unsupervised engine
Logistic Regression               Isolation Forest
Decision Tree                     (normal traffic only)
Random Forest  ← active           anomaly score = percentile
XGBoost                           against normal training data
        └──────────────┬───────────────┘
                       ▼
              Hybrid decision engine
        known attack OR unusual behaviour → alert + priority
                       │
        ┌──────────────┼────────────────┐
        ▼              ▼                ▼
   SHAP (XAI)    NetworkX graph    Evaluation report
        │              │                │
        └──────────────┼────────────────┘
                       ▼
              FastAPI + SQLAlchemy
             SQLite (dev) / PostgreSQL
                       ▼
            React + TypeScript dashboard
```

## Features

- **Dataset intake** — upload the real UNSW-NB15 or CICIDS2017 CSV. Column-alias
  mapping aligns both datasets. No synthetic rows are generated.
- **Known-attack detection** — Logistic Regression, Decision Tree, Random
  Forest and XGBoost, trained side by side for comparison.
- **Attack categories** — a multi-class Random Forest labels detected attacks
  (DoS, Exploits, Fuzzers, Reconnaissance, Backdoor, Generic, …).
- **Unknown-anomaly detection** — Isolation Forest trained on normal traffic
  only; score is the empirical percentile against normal behaviour.
- **Hybrid engine** — configurable threshold, priority calculation, agreement
  statistics, and clear separation between confirmed category and unusual
  behaviour.
- **Explainable AI** — SHAP TreeExplainer global importance and per-record
  contributions, plus plain-language evidence from feature deviations.
- **MITRE ATT&CK mapping** — each detected category links to a technique and
  tactic for analyst context.
- **Incident correlation** — real Zeek alerts from one source IP group into one incident
  with a risk score and category mix.
- **Analyst feedback loop** — confirm or reject alerts, then measure precision
  on reviewed alerts and false positives by category.
- **Behavioural drift** — PSI compares live traffic with the training
  distribution and warns when retraining is needed.
- **Network graph** — NetworkX metrics plus React Flow topology; suspicious
  nodes and edges are highlighted.
- **Evaluation** — accuracy, precision, recall, macro F1, ROC-AUC, PR-AUC,
  false-positive rate, confusion matrices, timing, unseen-attack experiment and
  UNSW ↔ CICIDS cross-dataset evaluation.
- **Live monitoring** — tail a **Zeek** `conn.log` from an authorised test
  network, then upload the conn.log or run the streaming agent. Flows are mapped to the canonical
  features, scored continuously and shown in real time. Zeek is free, open
  source and writes structured logs; CICFlowMeter remains an alternative.
- **Investigation workflow** — alert queue with priority, status and analyst
  notes stored in the database.
- **Reports** — download metrics CSV, alerts CSV and the complete JSON report.
- **Reproducibility** — fixed random state, stratified splits, stored reports.

## Tech stack

| Layer | Technology |
|---|---|
| Datasets | real UNSW-NB15 and CICIDS2017 CSV files |
| Data processing | pandas, NumPy, SciPy, scikit-learn |
| ML | scikit-learn, XGBoost |
| Anomaly detection | Isolation Forest |
| Explainability | SHAP |
| Graph analytics | NetworkX |
| Backend | FastAPI, Pydantic, SQLAlchemy, Uvicorn |
| Database | SQLite (dev), PostgreSQL (prod) |
| Frontend | React 18, TypeScript, Vite, Tailwind CSS |
| Charts / graph | Recharts, React Flow |
| Testing | pytest, HTTPX, Vitest, React Testing Library |
| Deployment | Docker, Docker Compose, GitHub Actions |

## Quick start (local)

Requirements: Python 3.11+, Node 18+.

```bash
# 1. Backend
cd backend
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

The API starts with an empty database and serves Swagger docs at
<http://localhost:8000/docs>. Upload a real CSV to begin.

```bash
# 2. Frontend (new terminal)
cd frontend
npm install
npm run dev
```

Open <http://localhost:3000>. Vite proxies `/api` to port 8000.

### Run an analysis

1. Open **Datasets** and upload the real UNSW-NB15 or CICIDS2017 CSV.
2. Open **Known Attack Detection**, pick the dataset and model, set the anomaly
   threshold, and press **Run analysis**.
3. Explore the overview, alerts, SHAP explanations, graph and performance pages.

## Docker Compose

```bash
docker compose up --build
```

- Frontend: <http://localhost:3000>
- API: <http://localhost:8000/docs>
- PostgreSQL 16 with a persistent volume; the API data folder is persisted too.

## Real datasets

The full official files are not redistributed. This repository includes two
small **real** samples for tests and a quick start:

- `data/real/unsw_nb15_real_sample_10000.csv` — 10,000 real UNSW-NB15 rows,
  stratified by attack category.
- `data/real/cicids2017_ddos_real_sample_5000.csv` — 5,000 real CICIDS2017
  Friday-DDoS rows.

Sources, original row counts, SHA-256 checksums and citations are in
[`data/real/README.md`](data/real/README.md). Upload the full official files for
the final research numbers. The pipeline never generates rows.

Shared canonical features (19):

`duration, src_pkts, dst_pkts, src_bytes, dst_bytes, rate, src_ttl, dst_ttl,
src_load, dst_load, src_jitter, dst_jitter, pkt_size_mean, srv_count, dst_count,
src_count, protocol, service, state`

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Service status |
| GET | `/api/datasets` | List datasets |
| POST | `/api/datasets/upload` | Upload and map a CSV |
| GET | `/api/datasets/{id}/preview` | Preview rows |
| POST | `/api/analyses` | Run the hybrid pipeline |
| GET | `/api/analyses` | Analysis history |
| GET | `/api/analyses/{id}` | Full report (SHAP, graph, metrics) |
| DELETE | `/api/analyses/{id}` | Delete run and alerts |
| DELETE | `/api/datasets/{id}` | Delete a dataset and its runs |
| POST | `/api/analyses/cross` | Cross-dataset evaluation |
| GET | `/api/analyses/{id}/alerts` | Alerts for one run |
| GET | `/api/alerts` | Alert queue (filter by status/priority) |
| PATCH | `/api/alerts/{id}` | Update status / add analyst note |
| GET | `/api/dashboard/overview` | Aggregated dashboard data |
| GET | `/api/analyses/{id}/export.json` | Full report download |
| GET | `/api/analyses/{id}/export/metrics.csv` | Metrics download |
| GET | `/api/analyses/{id}/export/alerts.csv` | Alerts download |
| POST | `/api/live/start` | Tail a Zeek conn.log on the server |
| POST | `/api/live/ingest` | Upload a real Zeek conn.log and score it |
| POST | `/api/live/ingest/lines` | Stream real Zeek lines from the agent |
| POST | `/api/live/stop` | Stop live monitoring |
| GET | `/api/live/status` | Monitor counters and state |
| GET | `/api/live/events` | Recent in-memory live events |
| GET | `/api/live/history` | Stored live events |
| GET | `/api/live/drift` | PSI drift report |
| DELETE | `/api/live/history` | Clear stored live events (optional source filter) |
| GET | `/api/incidents` | Alerts correlated by source IP |
| GET | `/api/feedback/summary` | Confirmed / false-positive quality |

## Evaluation approach

The pipeline reports supervised-only, anomaly-only and hybrid results on the
same held-out split, so the combination can be judged rather than assumed.

| Experiment | What it answers |
|---|---|
| Baseline comparison | Which classifier performs best on this dataset? |
| Supervised vs anomaly vs hybrid | Does combining improve recall without too many false positives? |
| Unseen-attack hold-out | Can the anomaly detector flag a category removed from training? |
| Cross-dataset evaluation | How well does a model trained on UNSW-NB15 generalise to CICIDS2017? |
| SHAP analysis | Which features drive predictions? |
| Graph investigation | Which devices and relationships carry suspicious traffic? |
| Timing | How fast is the pipeline? |

All reported numbers come from the uploaded real data. The repository sample
produces 8,171 unique rows after deduplication. The full UNSW-NB15 training
partition was also run locally: Random Forest F1 **0.9193**, XGBoost F1
**0.9251**, hybrid F1 **0.9087** on 25,543 held-out rows. Full details are in
[docs/METHODOLOGY.md](docs/METHODOLOGY.md).

## Project structure

```
backend/
  app/
    api.py              REST routes
    main.py             FastAPI app
    config.py           paths, thresholds, CORS
    database.py         SQLAlchemy engine/session
    models.py           Dataset, Analysis, Alert
    schemas.py          Pydantic contracts
    services/
      dataset.py        real CSV normalization, aliases
      pipeline.py       preprocessing, supervised + anomaly, hybrid, SHAP, graph
      live.py           Zeek conn.log parsing, scoring, drift, ingest
      mitre.py          ATT&CK category mapping
  tests/                pytest API, pipeline and live tests
frontend/
  src/
    api.ts              typed API client
    types.ts            report and entity types
    context/            selected-analysis state
    components/         layout and UI primitives
    pages/              overview, datasets, live monitoring, detection,
                        anomalies, alerts, explainability, graph,
                        reports, history, performance, how-it-works
  vercel.json           Vercel build and SPA rewrites
  src/lib/format.test.ts
render.yaml             Render blueprint (API + PostgreSQL)
docker-compose.yml
.github/workflows/ci.yml
docs/LIVE_MONITORING.md
docs/DEPLOYMENT.md
docs/METHODOLOGY.md
```

## Live monitoring

The **Live Monitoring** page scores real traffic from an authorised network.
It accepts only Zeek output:

- **Upload a conn.log** — works on the deployed Render API.
- **Tail a conn.log on the server** — for Docker or a local backend.
- **Run `scripts/zeek_agent.py`** — streams new real lines from the capture host
  to the API every few seconds.

See [docs/LIVE_MONITORING.md](docs/LIVE_MONITORING.md) for install, capture and
feature-mapping details. Live monitoring reuses the preprocessor and models
from a completed analysis, so live features match the training schema exactly.

## Deployment

- **Render** — API and PostgreSQL are deployed from this repository.
  API: <https://netsentry-api-xs0x.onrender.com>
- **Vercel** — dashboard is deployed from `frontend` with `VITE_API_URL` set.
  App: <https://network-analysis-project.vercel.app>
- **Blueprint** — `render.yaml` recreates the Render setup later.

The step-by-step guide is in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). The
service names and the Vercel project are `network-analysis`. Docker Compose
remains the best option for a long live-monitoring demonstration because the
free Render API sleeps when idle.

## Documentation

- [Architecture and technical reference](docs/ARCHITECTURE.md) — every layer,
  model, table, endpoint, algorithm and limit.
- [Why this project stands out](docs/WHY_THIS_PROJECT.md) — comparison with
  typical IDS projects and the viva demonstration plan.
- [Live monitoring with Zeek](docs/LIVE_MONITORING.md)
- [Deployment guide](docs/DEPLOYMENT.md)
- [Methodology and experiments](docs/METHODOLOGY.md)

## Production readiness

- Typed API contracts, validated uploads and a 100 MB request limit.
- PostgreSQL persistence with indexes; trained model bundles stored in the
  database, so a container restart does not break live scoring.
- Non-root Docker image, health check, request IDs, access logs and security
  headers.
- Restricted CORS, environment-based configuration and no secrets in Git.
- Backend tests (pytest), frontend tests (Vitest) and GitHub Actions CI.
- Recharts / React Flow, responsive layout, accessible labels and clear empty
  states.
- Repeated runs with a fixed seed and stored reports.

## Testing

```bash
cd backend && pytest
cd frontend && npm run build && npm test
```

The backend tests cover dataset mapping, the report contract, hybrid vs anomaly
behaviour, API upload/analysis/alert flow and cross-dataset evaluation.

## Deployment notes

- Deploy the backend (Render, Railway or a container host) with
  `DATABASE_URL` pointing at PostgreSQL.
- Deploy `frontend` to Vercel or any static host; set `VITE_API_URL` to the
  public API URL and add the frontend origin to `CORS_ORIGINS`.
- Or deploy the whole stack with `docker compose` on a single host.
- Never commit `.env` files or secrets.

## Limitations and future work

- The full UNSW-NB15 file needs about 860 MB of memory in the current
  pipeline. The free Render instance has 512 MB, so the deployed app uses the
  real 10,000-row sample. Run the full file on a larger instance or locally.
- Autoencoder anomaly detection, CIC IoT 2023 and Suricata support are planned
  extensions, not part of this build.
- SHAP values explain the model, not the ground truth.
- Alerts are investigation leads and need analyst validation.

## Academic deliverables

This repository supports the synopsis, literature review, system architecture,
methodology, experiments, report and research paper. Add the real dataset
results, screenshots and the cross-dataset table before submission.

## License

MIT — see [LICENSE](LICENSE).
