# Methodology and experiment plan

This document maps the NetSentry AI implementation to the research experiments
in the project synopsis. It is the working reference for the final report and
paper. Every number below comes from a real UNSW-NB15 or CICIDS2017 run.

## 1. Data

- UNSW-NB15 and CICIDS2017 are the primary datasets; CIC IoT 2023 is optional.
- Files are uploaded as real CSV. A column-alias table maps official names onto
  the shared 19-feature canonical schema (`backend/app/services/dataset.py`).
- No synthetic rows are generated. Missing values stay missing and are imputed
  by the training preprocessor.
- Provenance, checksums and citations are in `data/real/README.md`.
- Cleaning: drop duplicates, replace ±inf, coerce numerics, median-impute
  missing numeric values, most-frequent-impute categorical values.
- Encoding: one-hot for `protocol`, `service`, `state`; standard scaling for
  numeric features.
- Split: stratified train/test (default 75/25), fixed random state 42.
- Leakage control: the preprocessor, supervised model, category model and
  Isolation Forest fit on training rows only. The anomaly detector fits on
  normal training rows only.

## 2. Detection

**Supervised:** Logistic Regression, Decision Tree, Random Forest and XGBoost
are trained for comparison; the selected model (default Random Forest) drives
the final result. A separate Random Forest assigns attack categories to
detected attacks.

**Unsupervised:** Isolation Forest trained on normal traffic (220 trees for
small runs, 100 for runs above 8,000 rows to fit the 512 MB deployment). The
anomaly score is the empirical percentile of a record's raw score against the
normal training distribution, so `0.95` means "more unusual than 95% of normal
traffic".

**Hybrid:** an alert is raised when the supervised probability is ≥ 0.5 **or**
the anomaly score is ≥ the configured threshold. Priority:

| Condition | Priority |
|---|---|
| attack probability ≥ 0.9 | critical |
| attack probability ≥ 0.7, or both detectors agree | high |
| attack probability ≥ 0.5 | medium |
| anomaly only | low |

Records flagged only by the anomaly detector are labelled
"Unseen / unusual behaviour" and are never presented as confirmed attacks.

## 3. Explainability

SHAP TreeExplainer is used on the active tree model with a sample of up to 120
test records. The report stores:

- global mean absolute SHAP importance (top 15 features),
- per-record contributions for the 12 most suspicious sampled records,
- model impurity feature importance where available.

Positive contributions push the output towards attack, negative towards normal.

## 4. Graph analysis

Nodes are source and destination IPs from real Zeek events. Edges aggregate
connection counts. NetworkX computes degree, density, weighted degree and
top-connected devices. Nodes are marked suspicious when at least one attached
flow is flagged. UNSW-NB15 and CICIDS2017 CSV files have no IP columns, so the
pipeline returns an empty graph for them instead of inventing hosts. Use live
Zeek monitoring for the host graph.

## 5. Experiments

1. **Baseline comparison** — accuracy, precision, recall, F1, ROC-AUC, PR-AUC,
   FPR and training time for all four supervised models.
2. **Supervised vs anomaly vs hybrid** — same test split, side-by-side metrics.
3. **Unseen attack** — the rarest attack category is removed from supervised
   training; the pipeline reports the share of held-out records flagged by the
   anomaly detector and by the supervised model.
4. **Cross-dataset** — train on UNSW-NB15, test on CICIDS2017 (and reverse).
   Both datasets are mapped to the shared feature space first.
5. **Explainability** — global and individual SHAP analysis.
6. **Graph investigation** — suspicious relationships and highly connected
   devices.
7. **Resource evaluation** — pipeline duration, model training time, rows per
   second.

## 6. Reporting checklist

- [ ] Real dataset versions and row counts documented.
- [ ] Cleaning decisions (missing values, duplicates) recorded.
- [ ] Stratified split and random seed stated.
- [ ] Confusion matrices included for supervised, anomaly and hybrid.
- [ ] FPR and detection latency reported, not only accuracy.
- [ ] Cross-dataset table completed in both directions.
- [ ] SHAP plots exported from a real run.
- [ ] Limitations stated: dataset size, dropped duplicates and missing Zeek
      features are recorded.
- [ ] Every alert treated as an investigation lead, not a verdict.

## 7. Live monitoring experiment

- Capture on an authorised test network with Zeek (`conn.log`).
- Upload the log, tail it on a local server, or stream new lines with
  `scripts/zeek_agent.py`.
- Map flows to the canonical schema; features Zeek does not provide stay NaN and
  are imputed by the saved preprocessor. No value is invented.
- Reuse the exact preprocessor and models from a completed analysis.
- Score each flow with the supervised model and Isolation Forest.
- Record the event and raise an investigation alert above the threshold.
- Report: flows processed, suspicious rate, alert priority mix, latency and
  false positives inspected by the analyst.
- Report the Zeek version, capture interface and capture window. Only real
  captured traffic is evidence.

## 8. Measured benchmarks

### Full UNSW-NB15 training partition

| Item | Value |
|---|---|
| Rows in official file | 175,341 |
| Unique rows after deduplication | 102,172 |
| Train / test rows (75/25, stratified) | 76,629 / 25,543 |
| Random Forest accuracy / precision / recall / F1 | 0.9111 / 0.8607 / 0.9865 / 0.9193 |
| XGBoost accuracy / precision / recall / F1 | 0.9209 / 0.9000 / 0.9516 / 0.9251 |
| Hybrid accuracy / precision / recall / F1 | 0.8981 / 0.8414 / 0.9877 / 0.9087 |
| Isolation Forest precision / recall / F1 | 0.7573 / 0.1419 / 0.2390 |
| Attack-category accuracy / macro F1 | 0.6849 / 0.5123 |
| Unseen category (Worms) anomaly / supervised detection | 0.4412 / 1.0000 |
| Pipeline time | 46.6 s |
| Peak memory | 858 MB |

The full run does not fit the free 512 MB Render instance. The deployed app
therefore uses the 10,000-row real sample (8,171 unique rows, 6.9 s, 417 MB).
Use a 2 GB instance or a local machine for the full benchmark.

### Repository sample (deployed)

| Item | Value |
|---|---|
| Rows in sample file | 10,000 |
| Unique rows after deduplication | 8,171 |
| Random Forest F1 | 0.9305 |
| Hybrid F1 | 0.9236 |
| Hybrid recall | 0.9672 |
| Hybrid false-positive rate | 0.2142 |
| Attack-category accuracy | 0.7192 |

## 9. Deliverables checklist

- [ ] Working web application (dataset upload + live monitoring).
- [ ] ML and anomaly detection pipeline.
- [ ] SHAP explanations and network graph.
- [ ] Reports downloaded as CSV and JSON.
- [ ] Cross-dataset experiment table.
- [ ] Deployed API and dashboard (Render + Vercel).
- [ ] Research paper and final report.

## 10. Operational quality (feedback loop)

- Record analyst feedback on each alert: confirmed, false positive or unreviewed.
- Report precision on reviewed alerts and false positives by category.
- This complements test-set metrics: it measures the deployed system on real
  investigations.
- Review feedback before quoting it. It is self-reported.

## 10. Drift experiment

- Compare live flow values with training deciles using Population Stability
  Index (PSI).
- PSI < 0.10 stable, 0.10-0.25 watch, >= 0.25 shifted.
- A shifted feature is a reason to retrain, not evidence of an attack.
- Report the drift table and the retraining decision in the evaluation chapter.
