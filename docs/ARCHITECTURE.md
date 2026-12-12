# NetSentry AI — architecture and technical reference

This document explains every part of the system: what it does, why it exists,
how it works, and what its limits are. It is written for the final report, the
viva and future maintenance.

---

## 1. Purpose and scope

NetSentry AI detects known network attacks and unusual behaviour in network
traffic. It explains each alert, connects related alerts into incidents, and
measures its own real-world quality through analyst feedback.

It has two entry points:

1. **Dataset analysis** — upload a CSV (UNSW-NB15, CICIDS2017 or compatible).
2. **Live monitoring** — score a Zeek `conn.log` from an authorised test
   network: upload the conn.log, tail it on the server, or stream it with the
   agent.

The project is an investigation aid. It does not block traffic, and an anomaly
is never presented as a confirmed attack.

---

## 2. System context

```
                  ┌──────────────────────────────┐
                  │  React + TypeScript dashboard │
                  │  Vercel (static)             │
                  └──────────────┬───────────────┘
                                 │ HTTPS / JSON
                  ┌──────────────▼───────────────┐
                  │  FastAPI backend            │
                  │  Render (Docker)             │
                  │  Pydantic + SQLAlchemy       │
                  └───────┬──────────────┬───────┘
                          │              │
              ┌───────────▼───┐    ┌─────▼────────────┐
              │ PostgreSQL 16 │    │ Model artifacts  │
              │ reports,      │    │ stored as bytea  │
              │ alerts, events│    │ + /app/data files│
              └───────────────┘    └──────────────────┘
                          ▲
          ┌───────────────┴────────────────┐
          │  ML pipeline (scikit-learn,     │
          │  XGBoost, SHAP, NetworkX)       │
          └───────────────▲────────────────┘
                          │
              ┌───────────┴───────────┐
              │ CSV dataset           │
              │ Zeek conn.log / sim   │
              └───────────────────────┘
```

---

## 3. Data flow

### 3.1 Offline analysis

1. Dataset is loaded from CSV.
2. Column names are mapped to the canonical schema (aliases table).
3. Duplicates are dropped, infinities replaced, labels derived.
4. Stratified train/test split (default 75/25, seed 42).
5. Preprocessor fits on training rows only: median imputation, standard
   scaling, most-frequent imputation, one-hot encoding.
6. Four supervised models train on the same split.
7. A multi-class Random Forest learns attack categories from attack rows only.
8. Isolation Forest trains on normal training rows only.
9. Test rows are scored: supervised probability, anomaly percentile, category.
10. Hybrid policy creates alerts and priorities.
11. SHAP explains a sample of test records.
12. Evidence narratives compare each alerted row with training means.
13. NetworkX builds the IP graph; React Flow draws it.
14. Report, alerts and model bundle are stored. The bundle goes to disk and to
    PostgreSQL (`model_artifacts`), so a container restart does not lose it.

### 3.2 Live monitoring

```
Zeek conn.log ──tail──┐
                      ├── parse ── canonical row ── saved preprocessor ── models
Zeek agent ───────────┘                                   │
                                                          ▼
                              probability + anomaly percentile + category
                                                          │
                          ┌───────────────────────────────┼──────────────────┐
                          ▼                               ▼                  ▼
                  live_events table              risk stream          drift (PSI)
```

The monitor is a single background thread. It reads up to three flows per tick,
scores them, stores events, and keeps a 200-flow window for drift analysis.

---

## 4. Datasets and canonical schema

Supported sources:

- **UNSW-NB15** — official CSV files.
- **CICIDS2017** — MachineLearningCSV / generated flow CSV.
- **CIC IoT 2023** — optional future extension.
- **Real CSV sample** — real rows from the public dataset, included for tests
  and the free deployment. See `data/real/README.md`.

The real files are **not** redistributed. `backend/data/README.md` explains how
to download and upload them.

Both datasets are mapped onto 19 shared features:

| Type | Features |
|---|---|
| Numeric (16) | duration, src_pkts, dst_pkts, src_bytes, dst_bytes, rate, src_ttl, dst_ttl, src_load, dst_load, src_jitter, dst_jitter, pkt_size_mean, srv_count, dst_count, src_count |
| Categorical (3) | protocol, service, state |
| Metadata | src_ip, dst_ip, label, attack_cat |

Common official column names are normalised: `Flow Duration` → `duration`,
`Total Fwd Packets` → `src_pkts`, `Source IP` → `src_ip`, `Label` →
`label_raw`, and so on. Missing numeric features are imputed with the training
median. This is why the real datasets can be used without a custom loader.

**Leakage prevention.** The preprocessor, supervised models, category model and
anomaly detector are fit on training data only. The anomaly detector sees normal
training rows only. Test rows are transformed by the fitted preprocessor.

---

## 5. Supervised models

| Model | Role | Why it is used |
|---|---|---|
| Logistic Regression | baseline | simple, fast, interpretable coefficients |
| Decision Tree | interpretable tree | shows rule-style behaviour and overfitting risk |
| Random Forest | default detector | robust on mixed tabular features, handles imbalance with class weights |
| XGBoost | gradient boosting | strong tabular performance, comparison point |

All four train for every analysis, so the comparison is fair. The selected model
drives the hybrid result. A separate Random Forest assigns attack categories
(DoS, Exploits, Fuzzers, Reconnaissance, Backdoor, Generic, …).

Metrics: accuracy, precision, recall, F1, ROC-AUC, PR-AUC, false-positive rate,
confusion matrix, training time.

---

## 6. Unknown-anomaly detection

Isolation Forest is trained on normal training traffic only. It isolates a
record with random splits: unusual records need fewer splits.

The raw score is converted to a percentile against normal training scores:

```
anomaly_score = share of normal training scores below this record's raw score
```

So a threshold of `0.95` means “more unusual than 95% of known normal traffic”.
This makes the threshold explainable to a user. It is not a probability.

Default threshold: 0.95. Lower values catch more, with more false positives.

---

## 7. Hybrid decision engine

```
known_attack      = P(attack) >= 0.50
unusual_behaviour = anomaly_score >= threshold
alert             = known_attack OR unusual_behaviour
```

Priority:

| Condition | Priority |
|---|---|
| P(attack) ≥ 0.90 | critical |
| P(attack) ≥ 0.70, or both detectors agree | high |
| P(attack) ≥ 0.50 | medium |
| anomaly only | low |

Alert records store both scores, the category, MITRE mapping, evidence and a
narrative. Alerts are capped by priority (`30 critical, 35 high, 30 medium,
25 low`) so the queue contains a realistic mix instead of only the top scores.

---

## 8. Explainability

**SHAP TreeExplainer** runs on the active tree model for a sample of up to 120
test records. The report stores:

- global mean absolute SHAP importance (top 15),
- per-record contributions for the 12 most suspicious sampled records,
- model impurity importance where available.

**Evidence narrative.** For each alert, the pipeline compares numeric values
with training means and standard deviations. The three largest deviations
(|z| ≥ 1) become evidence:

```
Rate is higher than normal (1,208 vs 122);
Source TTL is lower than normal (31 vs 62).
```

This gives the analyst a plain-language reason, even for rows not in the SHAP
sample. SHAP answers “how did the model decide?”. Evidence answers “what is
different about this record?”.

---

## 9. MITRE ATT&CK mapping

Detected categories map to techniques and tactics:

| Category | Technique | Tactic |
|---|---|---|
| DoS / DDoS | T1498 | Impact |
| Exploits / Web Attack | T1190 | Initial Access |
| Fuzzers / Reconnaissance | T1595 | Reconnaissance |
| PortScan | T1046 | Discovery |
| Backdoor / Bot | T1071 | Command and Control |
| Brute Force | T1110 | Credential Access |
| Infiltration | T1078 | Initial Access |
| Worms | T1210 | Lateral Movement |
| Shellcode | T1055 | Privilege Escalation |

The mapping is a presentation aid. It does not claim the technique was observed.

---

## 10. Network graph

Nodes are source and destination IPs. Edges aggregate connection counts.
NetworkX computes degree, weighted degree, density, average degree and the most
connected devices. A node is marked suspicious if any attached flow is flagged.
The UI draws the topology with React Flow; suspicious nodes and edges are red.

The graph is a behavioural view. It helps an analyst see repeated channels and
highly connected hosts. It is not proof of compromise.

---

## 11. Incident correlation

Many alerts from one attacker should be one incident. `GET /api/incidents`
groups the latest alerts by source IP and computes:

```
risk = alerts×5 + critical×12 + distinct_categories×9 + max_score×30 + runs×4
```

The result includes severity, categories, MITRE techniques, first/last seen,
open count and feedback counts. Analysts can filter the queue by source IP.

---

## 12. Analyst feedback loop

Every alert can be marked:

- `unknown` — not reviewed,
- `confirmed` — a real attack,
- `false_positive` — a benign event.

`GET /api/feedback/summary` reports confirmed, false positives, unreviewed,
precision on reviewed alerts, and false positives by category. Test-set metrics
are not enough in production: this measures how the deployed system performs on
real investigations.

---

## 13. Behavioural drift

Live flows are compared with training quantiles using **Population Stability
Index**:

```
PSI = Σ (actual_share − expected_share) × ln(actual_share / expected_share)
```

Interpreting PSI:

| PSI | Meaning |
|---|---|
| < 0.10 | stable |
| 0.10–0.25 | watch |
| ≥ 0.25 | shifted; retrain with recent data |

Drift is a data-quality signal, not an attack. It tells the analyst when the
model's assumptions no longer match the network.

---

## 14. Live capture with Zeek

Zeek is free, open source and writes structured `conn.log` files (TSV with a
`#fields` header, or JSON). The backend tails the file, parses each record and
maps Zeek fields to the canonical schema.

| Zeek | Canonical |
|---|---|
| duration | duration |
| orig_pkts / resp_pkts | src_pkts / dst_pkts |
| orig_bytes / resp_bytes | src_bytes / dst_bytes |
| bytes/duration | rate, loads |
| proto, service, conn_state | protocol, service, state |
| id.orig_h, id.resp_h | src_ip, dst_ip |

Zeek does not provide TTL, jitter or connection counts. These are defaulted or
imputed, and this limitation is documented. Fields Zeek does not export stay
missing; the parser does not invent TTL, jitter or count values.

Only capture traffic on a network you own or have written permission to monitor.

---

## 15. Backend design

- **FastAPI** — typed REST, automatic OpenAPI docs, async request handling.
- **Pydantic** — request and response validation.
- **SQLAlchemy 2.0** — ORM for SQLite and PostgreSQL.
- **Uvicorn** — ASGI server. One worker keeps the live monitor consistent.

Tables:

| Table | Purpose |
|---|---|
| datasets | dataset metadata and file path |
| analyses | run status, duration, full JSON report |
| alerts | priority, status, MITRE, evidence, narrative, feedback |
| live_events | scored live flows |
| model_artifacts | trained bundle stored as binary in PostgreSQL |

Light migrations add new columns to existing deployments at startup. Indexes
cover `alerts.analysis_id`, `alerts.src_ip` and `live_events.created_at`.

Security and reliability:

- request body limit (100 MB),
- request IDs and access logs,
- security headers,
- restricted CORS,
- upload validation (CSV, row count, both classes),
- model persistence in PostgreSQL,
- health check endpoint,
- non-root Docker user.

---

## 16. Frontend design

React 18 + TypeScript + Vite + Tailwind CSS. Pages:

| Page | Purpose |
|---|---|
| Security Overview | traffic totals, attack mix, model comparison, recent alerts |
| Dataset Analysis | real CSV upload, preview |
| Live Monitoring | real Zeek upload/tail/agent, live risk stream, drift, events |
| Threat Detection | run analysis, metrics, confusion matrices, categories |
| Unknown Anomalies | anomaly metrics, distribution, unseen-attack experiment |
| Investigation Alerts | incidents, feedback, alert queue and notes |
| Explainable AI | global and per-record SHAP |
| Network Graph | IP topology |
| Reports | CSV and JSON downloads |
| How It Works | plain explanation of the system |
| Analysis History | stored runs, delete, select |
| Model Performance | baselines, unseen attacks, cross-dataset evaluation |

Recharts draws metrics, React Flow draws the graph, Lucide supplies icons.
Axios calls the API with a 180 s timeout. A shared context stores the selected
analysis.

---

## 17. Testing

- **pytest** — preprocessing, report contract, Zeek parsing, MITRE mapping, API
  upload, analysis, exports, feedback, incidents, live monitor, drift, cross
  evaluation.
- **HTTPX / TestClient** — API tests against a temporary database.
- **Vitest** — frontend formatting helpers.
- **GitHub Actions** — runs backend and frontend checks on push and pull request.

---

## 18. Deployment

- **Render** — Docker web service + PostgreSQL. Blueprint in `render.yaml`.
- **Vercel** — static frontend, `VITE_API_URL` points at Render.
- **Docker Compose** — one-command local stack with PostgreSQL.

Free-tier notes: Render sleeps when idle, and its filesystem resets on restart.
The database stores dataset payloads, model artifacts and alerts, so analyses
and live monitoring survive a restart. A dataset without a file or payload must
be uploaded again. The first request after sleep is slow.

---

## 19. Limits and ethics

- The 10,000-row sample is real but small. Use the full official file for the
  paper, on a machine with at least 1 GB free memory.
- Zeek lacks some training features, so live precision differs from offline.
- SHAP explains the model, not ground truth.
- Unknown anomalies are leads, not confirmed attacks.
- Drift means retrain; it does not mean attack.
- Only capture authorised traffic.
- Analyst feedback is self-reported and should be reviewed.

---

## 20. Research experiments

1. Baseline model comparison.
2. Supervised vs anomaly vs hybrid.
3. Unseen-attack hold-out.
4. UNSW → CICIDS and reverse cross-dataset evaluation.
5. SHAP global and individual analysis.
6. Graph investigation.
7. Timing and throughput.
8. Live monitoring and drift.
9. Feedback-based operational precision.
