# Why NetSentry AI stands out

Most student intrusion-detection projects stop at “train a classifier and show
accuracy”. NetSentry AI is built as an investigation system. This document
compares common approaches with this project and lists the unique parts you can
demonstrate in the viva.

---

## Common project vs NetSentry AI

| Capability | Typical student IDS | NetSentry AI |
|---|---|---|
| Dataset upload | fixed notebook | CSV upload, alias mapping, validation, preview |
| Known attacks | one classifier | four baselines, fair comparison, category model |
| Unknown attacks | none | Isolation Forest trained on normal traffic only |
| Alert decision | classifier threshold | explicit hybrid policy with priorities |
| Explainability | feature importance chart | SHAP global + per-record + plain-language evidence |
| Alert grouping | flat list | correlated incidents by source IP |
| Quality measurement | test-set accuracy only | analyst-confirmed precision and false positives by category |
| Data shift | ignored | live drift monitoring with PSI |
| Network view | static image | interactive IP graph, suspicious nodes highlighted |
| Live traffic | described as future work | real Zeek upload, tail and streaming agent |
| Reports | screenshots | metrics CSV, alerts CSV, full JSON export |
| Data provenance | unknown or mixed | real datasets with checksums, citations and samples |
| Cross-dataset | not attempted | UNSW ↔ CICIDS evaluation in both directions |
| Reproducibility | random notebook cells | seeds, stored reports, model artifacts |
| Deployment | localhost only | live dashboard on Vercel + API on Render |
| Testing | manual | pytest, HTTPX, Vitest, GitHub Actions |

---

## The six differentiators

### 1. Hybrid detection with a measured decision policy

Supervised detection learns known attacks. Isolation Forest learns normal
traffic. The system evaluates supervised-only, anomaly-only and hybrid results
on the same held-out split. You can therefore show whether the combination
helps, instead of claiming it helps.

### 2. Explanations a human can act on

SHAP gives model-level and record-level contributions. On top of that, each
alert carries the three features that differ most from normal traffic, with the
actual value and the baseline mean. Example:

> Rate is higher than normal (1,208 vs 122); source TTL is lower than normal
> (31 vs 62); source connections are higher than normal (85 vs 9).

This is the “why” that a security analyst asks first.

### 3. Incident correlation

Forty real Zeek alerts from one host become one incident with a risk score,
attack categories, MITRE techniques and a time range. This mirrors how a SOC
works and is easy to demonstrate: open the alerts page and click an incident.
Dataset files without IP columns show no incident rather than a made-up host.

### 4. Analyst feedback loop

Every alert can be confirmed or marked false positive. The dashboard reports
precision on reviewed alerts and false positives by attack category. This turns
the project from a model demo into an operational tool, and it gives the report
a real evaluation section that test accuracy cannot provide.

### 5. Behavioural drift monitoring

Live traffic is compared with training quantiles using PSI. When the network
changes, the dashboard says “shifted” and recommends retraining. Very few
student projects check that their model still applies to current traffic.

### 6. Cross-dataset research

Train on one dataset and test on another in either direction. The performance
drop quantifies domain shift: the hardest and most interesting research question
in network intrusion detection.

---

## What to show in the viva

1. Upload the real UNSW-NB15 or CICIDS2017 file. Run an analysis.
2. Open the comparison table: four models on one split.
3. Open the hybrid panel: supervised vs anomaly vs hybrid.
4. Open an alert: probability, anomaly, MITRE technique, evidence, narrative.
5. Mark it false positive, then show the feedback summary change.
6. Open the incidents panel: many alerts grouped by source.
7. Upload a real Zeek `conn.log` from your lab capture: scores, drift, events.
8. Start the agent and show new flows arriving from the capture host.
9. Download metrics CSV, alerts CSV and the JSON report.
10. Show the cross-dataset experiment and explain domain shift.

---

## Honest limits

- Real Zeek features differ from the training schema; live scores are less
  precise than offline scores.
- The full dataset needs more memory than the free hosting tier. Use the real
  sample for the deployed app and the full file for the paper.
- Feedback is self-reported and needs review.
- PSI detects distribution change, not attacks.
- The system supports an analyst; it does not replace one.

Being clear about these limits makes the work stronger, not weaker.
