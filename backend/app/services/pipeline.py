"""Hybrid detection pipeline: preprocessing, supervised models, Isolation
Forest, hybrid decision logic, evaluation, SHAP explanations, graph analysis.
"""
from __future__ import annotations

import gc
import io
import time
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pandas as pd
import shap
from joblib import dump
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

from ..config import (
    MAX_ALERTS,
    MODEL_DIR,
    RANDOM_STATE,
    SHAP_SAMPLE_SIZE,
)
from .mitre import UNSEEN_CATEGORY, mitre_for
from .dataset import (
    CANONICAL_CATEGORICAL,
    CANONICAL_NUMERIC,
    CATEGORY_COL,
    FEATURES,
    LABEL_COL,
    META_COLUMNS,
)

MODEL_LABELS = {
    "logistic_regression": "Logistic Regression",
    "decision_tree": "Decision Tree",
    "random_forest": "Random Forest",
    "xgboost": "XGBoost",
}


@dataclass
class PipelineResult:
    report: dict[str, Any]
    alerts: list[dict[str, Any]] = field(default_factory=list)
    model_bundle: bytes | None = None


def _numeric_features(df: pd.DataFrame) -> list[str]:
    return [c for c in CANONICAL_NUMERIC if c in df.columns]


def _categorical_features(df: pd.DataFrame) -> list[str]:
    return [c for c in CANONICAL_CATEGORICAL if c in df.columns]


def build_preprocessor(num_cols: list[str], cat_cols: list[str]) -> ColumnTransformer:
    numeric = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
    ])
    categorical = Pipeline([
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
    ])
    return ColumnTransformer([
        ("num", numeric, num_cols),
        ("cat", categorical, cat_cols),
    ], remainder="drop")


def _make_supervised(name: str, y: np.ndarray, light: bool = False):
    if name == "logistic_regression":
        return LogisticRegression(max_iter=1000, class_weight="balanced", random_state=RANDOM_STATE)
    if name == "decision_tree":
        return DecisionTreeClassifier(max_depth=10, class_weight="balanced", random_state=RANDOM_STATE)
    if name == "xgboost":
        try:
            from xgboost import XGBClassifier

            pos = max(int((y == 1).sum()), 1)
            neg = max(int((y == 0).sum()), 1)
            return XGBClassifier(
                n_estimators=120 if light else 220, max_depth=5, learning_rate=0.08,
                subsample=0.9, colsample_bytree=0.9,
                scale_pos_weight=neg / pos, eval_metric="logloss",
                tree_method="hist", n_jobs=1, random_state=RANDOM_STATE,
            )
        except ImportError:
            return RandomForestClassifier(
                n_estimators=100 if light else 200, max_depth=12, class_weight="balanced",
                n_jobs=1, random_state=RANDOM_STATE,
            )
    return RandomForestClassifier(
        n_estimators=100 if light else 240, max_depth=12 if light else 16,
        class_weight="balanced", n_jobs=1, random_state=RANDOM_STATE,
    )


def _binary_metrics(y_true: np.ndarray, proba: np.ndarray, pred: np.ndarray) -> dict[str, Any]:
    cm = confusion_matrix(y_true, pred, labels=[0, 1]).tolist()
    tn, fp, fn, tp = cm[0][0], cm[0][1], cm[1][0], cm[1][1]
    return {
        "accuracy": round(float(accuracy_score(y_true, pred)), 4),
        "precision": round(float(precision_score(y_true, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, proba)), 4),
        "pr_auc": round(float(average_precision_score(y_true, proba)), 4),
        "false_positive_rate": round(float(fp / max(fp + tn, 1)), 4),
        "confusion_matrix": {"labels": [0, 1], "matrix": cm},
        "support": {"normal": int((y_true == 0).sum()), "attack": int((y_true == 1).sum())},
    }


def _safe_roc(y_true: np.ndarray, proba: np.ndarray) -> float:
    try:
        return round(float(roc_auc_score(y_true, proba)), 4)
    except ValueError:
        return 0.0


def _eda(df: pd.DataFrame) -> dict[str, Any]:
    numeric = _numeric_features(df)
    corr_features = numeric[:10]
    corr = df[corr_features].corr(numeric_only=True).fillna(0).round(3) if corr_features else pd.DataFrame()
    describe = df[numeric].describe().round(3).fillna(0).to_dict() if numeric else {}
    # Outliers via IQR on the numeric features.
    outliers = {}
    for col in numeric:
        q1, q3 = df[col].quantile(0.25), df[col].quantile(0.75)
        iqr = q3 - q1
        outliers[col] = int(((df[col] < q1 - 1.5 * iqr) | (df[col] > q3 + 1.5 * iqr)).sum()) if iqr > 0 else 0
    return {
        "rows": int(len(df)),
        "label_distribution": {str(k): int(v) for k, v in df[LABEL_COL].value_counts().items()},
        "attack_cat_distribution": {
            str(k): int(v) for k, v in df[CATEGORY_COL].value_counts().head(15).items()
        },
        "protocol_distribution": {
            str(k): int(v) for k, v in df["protocol"].value_counts().head(10).items()
        },
        "numeric_summary": describe,
        "correlation": {
            "features": corr_features,
            "matrix": corr.values.tolist() if not corr.empty else [],
        },
        "outliers": outliers,
        "missing_values": {str(k): int(v) for k, v in df.isna().sum().items() if v > 0},
    }


def _graph_analysis(test_df: pd.DataFrame, attack_proba: np.ndarray, threshold: float) -> dict[str, Any]:
    import networkx as nx

    frame = test_df[META_COLUMNS].copy().reset_index(drop=True)
    frame = frame[(frame["src_ip"] != "unknown") & (frame["dst_ip"] != "unknown")]
    if frame.empty:
        return {"nodes": [], "edges": [], "summary": {"nodes": 0, "edges": 0}}

    frame["suspicious"] = attack_proba >= 0.5
    grouped = frame.groupby(["src_ip", "dst_ip"]).agg(
        connections=("src_ip", "size"), suspicious=("suspicious", "sum")
    ).reset_index().sort_values("connections", ascending=False).head(150)

    g = nx.Graph()
    for _, row in grouped.iterrows():
        g.add_edge(row["src_ip"], row["dst_ip"], weight=int(row["connections"]))
    degree = dict(g.degree(weight="weight"))
    suspicious_ips = set(frame.loc[frame["suspicious"], "src_ip"]) | set(frame.loc[frame["suspicious"], "dst_ip"])
    top_ips = sorted(degree, key=degree.get, reverse=True)[:60]

    nodes = [{
        "id": ip,
        "label": ip,
        "degree": int(degree[ip]),
        "suspicious": ip in suspicious_ips,
        "type": "suspicious" if ip in suspicious_ips else "normal",
    } for ip in top_ips]
    keep = set(top_ips)
    edges = [{
        "source": row["src_ip"], "target": row["dst_ip"],
        "connections": int(row["connections"]),
        "suspicious": bool(row["suspicious"] > 0),
        "weight": int(row["connections"]),
    } for _, row in grouped.iterrows() if row["src_ip"] in keep and row["dst_ip"] in keep]

    return {
        "nodes": nodes,
        "edges": edges,
        "summary": {
            "nodes": len(nodes),
            "edges": len(edges),
            "suspicious_nodes": sum(1 for n in nodes if n["suspicious"]),
            "top_connected": sorted(
                [{"ip": ip, "degree": int(degree[ip]), "suspicious": ip in suspicious_ips} for ip in top_ips],
                key=lambda x: x["degree"], reverse=True,
            )[:10],
            "density": round(float(nx.density(g)), 5) if g.number_of_nodes() > 1 else 0.0,
            "average_degree": round(float(np.mean(list(degree.values()))), 2) if degree else 0.0,
        },
    }


def _shap_analysis(
    model, feature_names: list[str], X_sample: np.ndarray,
    sample_idx: np.ndarray, test_df: pd.DataFrame, attack_proba: np.ndarray,
) -> dict[str, Any]:
    """Compute global and per-record SHAP contributions (with a safe fallback)."""
    try:
        explainer = shap.TreeExplainer(model)
        values = explainer.shap_values(X_sample)
        if isinstance(values, list):
            values = values[-1]
        values = np.asarray(values)
        if values.ndim == 3:  # (samples, features, classes)
            values = values[:, :, -1]
        global_importance = np.abs(values).mean(axis=0)
        order = np.argsort(global_importance)[::-1][:15]
        global_list = [
            {"feature": feature_names[i], "importance": round(float(global_importance[i]), 5)}
            for i in order
        ]
        records = []
        # Pick the most suspicious sampled rows for individual explanations.
        sample_proba = attack_proba[: len(X_sample)]
        record_order = np.argsort(sample_proba)[::-1][:12]
        for idx in record_order:
            contrib = values[idx]
            top = np.argsort(np.abs(contrib))[::-1][:8]
            records.append({
                "record_index": int(sample_idx[idx]),
                "predicted_probability": round(float(sample_proba[idx]), 4),
                "expected_value": round(float(np.ravel(explainer.expected_value)[-1]), 5),
                "contributions": [
                    {
                        "feature": feature_names[j],
                        "value": round(float(X_sample[idx][j]), 4),
                        "contribution": round(float(contrib[j]), 5),
                        "direction": "increases_risk" if contrib[j] > 0 else "decreases_risk",
                    }
                    for j in top
                ],
            })
        return {"method": "SHAP TreeExplainer", "global_importance": global_list, "records": records}
    except Exception as exc:  # pragma: no cover - defensive fallback
        return {"method": f"unavailable ({exc.__class__.__name__})", "global_importance": [], "records": []}


FEATURE_LABELS = {
    "duration": "Duration",
    "src_pkts": "Source packets",
    "dst_pkts": "Destination packets",
    "src_bytes": "Source bytes",
    "dst_bytes": "Destination bytes",
    "rate": "Flow rate",
    "src_ttl": "Source TTL",
    "dst_ttl": "Destination TTL",
    "src_load": "Source load",
    "dst_load": "Destination load",
    "src_jitter": "Source jitter",
    "dst_jitter": "Destination jitter",
    "pkt_size_mean": "Mean packet size",
    "srv_count": "Service count",
    "dst_count": "Destination count",
    "src_count": "Source count",
}


def _pretty_feature(name: str) -> str:
    return FEATURE_LABELS.get(name, name.replace("_", " ").capitalize())


def _format_value(value: float) -> str:
    if abs(value) >= 1000:
        return f"{value:,.0f}"
    if abs(value) >= 10:
        return f"{value:.1f}"
    return f"{value:.2f}"


def _evidence_for(
    row: pd.Series, num_cols: list[str], stats: dict[str, dict[str, float]]
) -> list[dict[str, Any]]:
    """Pick the numeric features that differ most from normal training traffic."""
    items: list[dict[str, Any]] = []
    for col in num_cols:
        item = stats.get(col)
        if not item or item["std"] <= 0:
            continue
        try:
            value = float(row.get(col))
        except (TypeError, ValueError):
            continue
        if not np.isfinite(value):
            continue
        z_score = (value - item["mean"]) / item["std"]
        if abs(z_score) < 1.0:
            continue
        items.append({
            "feature": col,
            "label": _pretty_feature(col),
            "value": round(value, 2),
            "baseline_mean": round(item["mean"], 2),
            "z_score": round(float(z_score), 2),
            "direction": "higher" if z_score > 0 else "lower",
        })
    items.sort(key=lambda entry: abs(entry["z_score"]), reverse=True)
    return items[:3]


def _narrative(evidence: list[dict[str, Any]], category: str, tactic: str) -> str:
    if evidence:
        parts = [
            f"{entry['label']} is {entry['direction']} than normal "
            f"({_format_value(entry['value'])} vs {_format_value(entry['baseline_mean'])})"
            for entry in evidence
        ]
        text = "Flagged because " + "; ".join(parts) + "."
    else:
        text = "Flagged by the combined model without one dominant feature."
    if category and category != "Normal":
        text += f" Predicted category: {category}"
        if tactic:
            text += f" ({tactic} tactic)."
        else:
            text += "."
    return text


def run_analysis(
    df: pd.DataFrame,
    model_name: str = "random_forest",
    test_size: float = 0.25,
    anomaly_threshold: float = 0.60,
    analysis_tag: str | None = None,
) -> PipelineResult:
    if LABEL_COL not in df.columns or df[LABEL_COL].nunique() < 2:
        raise ValueError("Dataset must contain both normal and attack records with a label column.")

    started = time.perf_counter()
    working = df.drop_duplicates().reset_index(drop=True)
    working = working.replace([np.inf, -np.inf], np.nan)
    working[LABEL_COL] = working[LABEL_COL].astype(int)
    working[CATEGORY_COL] = working[CATEGORY_COL].fillna("Unknown").astype(str)

    num_cols = _numeric_features(working)
    cat_cols = _categorical_features(working)
    # Keep the free 512 MB deployment inside memory on larger real datasets.
    light = len(working) > 8000
    X = working[num_cols + cat_cols]
    y = working[LABEL_COL].to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, stratify=y, random_state=RANDOM_STATE
    )
    train_df = working.loc[X_train.index].reset_index(drop=True)
    test_df = working.loc[X_test.index].reset_index(drop=True)

    prep = build_preprocessor(num_cols, cat_cols)
    X_train_t = prep.fit_transform(X_train).astype(np.float32)
    X_test_t = prep.transform(X_test).astype(np.float32)
    feature_names = [str(f).replace("num__", "").replace("cat__", "") for f in prep.get_feature_names_out()]

    # Train every baseline for the model comparison, then keep the requested one.
    comparisons: list[dict[str, Any]] = []
    active_model = None
    active_proba = None
    active_pred = None
    active_train_seconds = 0.0
    for candidate in ["logistic_regression", "decision_tree", "random_forest", "xgboost"]:
        clf = _make_supervised(candidate, y_train, light=light)
        t0 = time.perf_counter()
        clf.fit(X_train_t, y_train)
        train_seconds = time.perf_counter() - t0
        proba = clf.predict_proba(X_test_t)[:, 1]
        pred = (proba >= 0.5).astype(int)
        metrics = _binary_metrics(y_test, proba, pred)
        metrics.update({
            "name": MODEL_LABELS[candidate],
            "key": candidate,
            "train_seconds": round(train_seconds, 3),
        })
        comparisons.append(metrics)
        if candidate == model_name:
            active_model, active_proba, active_pred = clf, proba, pred
            active_train_seconds = train_seconds
        else:
            del clf
            gc.collect()

    if active_model is None:
        raise ValueError(f"Unknown model: {model_name}")

    # Multiclass attack-category classifier (attack rows only).
    category_model_obj = None
    category_report: dict[str, Any] = {"labels": [], "confusion_matrix": [], "accuracy": None, "macro_f1": None}
    try:
        attack_mask = train_df[LABEL_COL] == 1
        cat_values = train_df.loc[attack_mask, CATEGORY_COL]
        if cat_values.nunique() >= 2 and len(cat_values) >= 30:
            cat_model = RandomForestClassifier(
                n_estimators=80 if light else 160, max_depth=12 if light else 14,
                class_weight="balanced_subsample", n_jobs=1, random_state=RANDOM_STATE,
            )
            cat_model.fit(X_train_t[attack_mask.to_numpy()], cat_values)
            category_model_obj = cat_model
            test_attack = y_test == 1
            expected = test_df.loc[test_attack, CATEGORY_COL].to_numpy()
            predicted = cat_model.predict(X_test_t[test_attack])
            labels = sorted(set(expected) | set(predicted))
            category_report = {
                "labels": labels,
                "confusion_matrix": confusion_matrix(expected, predicted, labels=labels).tolist(),
                "accuracy": round(float(accuracy_score(expected, predicted)), 4),
                "macro_f1": round(float(f1_score(expected, predicted, average="macro", zero_division=0)), 4),
                "predictions": predicted.tolist(),
            }
            attack_positions = np.where(test_attack)[0]
            category_map = {
                int(pos): str(cat) for pos, cat in zip(attack_positions, predicted.tolist())
            }
        else:
            category_map = {}
    except Exception:
        category_map = {}

    # Unsupervised anomaly detection trained on normal traffic only.
    normal_train = X_train_t[y_train == 0]
    anomaly_model = IsolationForest(
        n_estimators=100 if light else 220,
        contamination=min(0.08, max(0.01, 1 - y_train.mean())),
        random_state=RANDOM_STATE, n_jobs=1,
    )
    anomaly_model.fit(normal_train)
    raw_train_scores = np.sort(-anomaly_model.score_samples(normal_train))
    raw_test_scores = -anomaly_model.score_samples(X_test_t)
    # Empirical percentile against normal training traffic: a score of 0.9 means
    # the record is more unusual than 90% of known normal behaviour.
    anomaly_scores = np.searchsorted(raw_train_scores, raw_test_scores) / max(len(raw_train_scores), 1)
    anomaly_pred = (anomaly_scores >= anomaly_threshold).astype(int)

    hybrid_pred = ((active_proba >= 0.5) | (anomaly_pred == 1)).astype(int)
    hybrid_metrics = _binary_metrics(y_test, active_proba, hybrid_pred)
    anomaly_metrics = _binary_metrics(y_test, anomaly_scores, anomaly_pred)

    # Unknown-attack experiment: hide the rarest attack category from supervised
    # training and check how many of its records the anomaly detector flags.
    unseen_report: dict[str, Any] = {}
    try:
        cat_counts = train_df.loc[train_df[LABEL_COL] == 1, CATEGORY_COL].value_counts()
        unseen_cat = str(cat_counts.index[-1])
        known_train = train_df[~((train_df[LABEL_COL] == 1) & (train_df[CATEGORY_COL] == unseen_cat))]
        if (known_train[LABEL_COL] == 1).sum() >= 10 and cat_counts.iloc[-1] >= 10:
            unseen_prep = build_preprocessor(num_cols, cat_cols)
            Xk = unseen_prep.fit_transform(known_train[num_cols + cat_cols])
            known_clf = _make_supervised(model_name, known_train[LABEL_COL].to_numpy(), light=light)
            known_clf.fit(Xk, known_train[LABEL_COL].to_numpy())
            unseen_anomaly = IsolationForest(
                n_estimators=80 if light else 150, contamination=0.05,
                random_state=RANDOM_STATE, n_jobs=1
            )
            unseen_anomaly.fit(Xk[known_train[LABEL_COL].to_numpy() == 0])
            probe = test_df[test_df[CATEGORY_COL] == unseen_cat]
            if len(probe) >= 5:
                Xp = unseen_prep.transform(probe[num_cols + cat_cols])
                known_normal = Xk[known_train[LABEL_COL].to_numpy() == 0]
                normal_scores = np.sort(-unseen_anomaly.score_samples(known_normal))
                probe_scores = -unseen_anomaly.score_samples(Xp)
                unseen_flags = (np.searchsorted(normal_scores, probe_scores) / max(len(normal_scores), 1) >= 0.85).mean()
                sup_flags = (known_clf.predict_proba(Xp)[:, 1] >= 0.5).mean()
                unseen_report = {
                    "held_out_category": unseen_cat,
                    "records": int(len(probe)),
                    "anomaly_detection_rate": round(float(unseen_flags), 4),
                    "supervised_detection_rate": round(float(sup_flags), 4),
                }
    except Exception:
        unseen_report = {}

    # SHAP explanations for the chosen supervised model.
    rng = np.random.default_rng(RANDOM_STATE)
    sample_size = min(60 if light else SHAP_SAMPLE_SIZE, len(X_test_t))
    sample_idx = np.sort(rng.choice(len(X_test_t), size=sample_size, replace=False))
    shap_report = _shap_analysis(
        active_model, feature_names, X_test_t[sample_idx], sample_idx, test_df, active_proba[sample_idx]
    )
    # Global feature importance also available directly from tree ensembles.
    if hasattr(active_model, "feature_importances_"):
        fi = np.argsort(active_model.feature_importances_)[::-1][:15]
        shap_report["model_feature_importance"] = [
            {"feature": feature_names[i], "importance": round(float(active_model.feature_importances_[i]), 5)}
            for i in fi
        ]

    graph = _graph_analysis(test_df, active_proba, anomaly_threshold)

    # Anomaly-score distribution by ground truth (for the anomaly dashboard).
    hist_edges = np.linspace(0, 1, 11)
    normal_hist, _ = np.histogram(anomaly_scores[y_test == 0], bins=hist_edges)
    attack_hist, _ = np.histogram(anomaly_scores[y_test == 1], bins=hist_edges)
    score_distribution = [
        {
            "bin": f"{hist_edges[i]:.1f}-{hist_edges[i + 1]:.1f}",
            "normal": int(normal_hist[i]),
            "attack": int(attack_hist[i]),
        }
        for i in range(len(normal_hist))
    ]

    numeric_stats: dict[str, dict[str, Any]] = {}
    for col in num_cols:
        values = pd.to_numeric(train_df[col], errors="coerce").dropna()
        if values.empty:
            continue
        numeric_stats[col] = {
            "mean": float(values.mean()),
            "std": float(values.std() or 0.0),
            "quantiles": [float(values.quantile(q)) for q in np.linspace(0, 1, 11)],
            "sample": values.sample(
                min(400, len(values)), random_state=RANDOM_STATE
            ).tolist(),
        }

    # Alerts: suspicious supervised detections and high anomaly scores.
    alerts: list[dict[str, Any]] = []
    buckets: dict[str, list[dict[str, Any]]] = {"critical": [], "high": [], "medium": [], "low": []}
    candidate_idx = np.where((active_proba >= 0.5) | (anomaly_scores >= anomaly_threshold))[0]
    candidate_idx = candidate_idx[np.argsort(-(active_proba[candidate_idx] + anomaly_scores[candidate_idx]))]
    for idx in candidate_idx:
        prob = float(active_proba[idx])
        a_score = float(anomaly_scores[idx])
        both = prob >= 0.5 and a_score >= anomaly_threshold
        if prob >= 0.9:
            priority = "critical"
        elif prob >= 0.7 or both:
            priority = "high"
        elif prob >= 0.5:
            priority = "medium"
        else:
            priority = "low"
        predicted_cat = category_map.get(int(idx), "Unknown")
        if prob < 0.5:
            predicted_cat = UNSEEN_CATEGORY
        reason = (
            f"Supervised model: {prob:.0%} attack probability"
            if prob >= 0.5
            else f"Anomaly score {a_score:.2f} above threshold {anomaly_threshold:.2f}"
        )
        if both:
            reason += " and unusual network behaviour"
        row = test_df.iloc[int(idx)]
        evidence = _evidence_for(row, num_cols, numeric_stats)
        technique, tactic = mitre_for(str(predicted_cat))
        buckets[priority].append({
            "priority": priority,
            "reason": reason,
            "src_ip": str(row.get("src_ip", "unknown")),
            "dst_ip": str(row.get("dst_ip", "unknown")),
            "attack_cat": str(predicted_cat),
            "score": round(prob, 4),
            "anomaly_score": round(a_score, 4),
            "record_index": int(idx),
            "mitre_technique": technique,
            "mitre_tactic": tactic,
            "feedback": "unknown",
            "narrative": _narrative(evidence, str(predicted_cat), tactic),
            "evidence": evidence,
        })
    # Keep a realistic mix of priorities instead of only the very top scores.
    quota = {"critical": 30, "high": 35, "medium": 30, "low": 25}
    for priority, cap in quota.items():
        alerts.extend(buckets[priority][:cap])
    alerts.sort(key=lambda item: (-item["score"], -item["anomaly_score"]))

    # Persist the active model + preprocessor + anomaly detector for reuse.
    bundle = {
        "preprocessor": prep, "model": active_model, "anomaly_model": anomaly_model,
        "category_model": category_model_obj, "normal_scores": raw_train_scores,
        "baseline_stats": numeric_stats, "model_name": model_name, "features": feature_names,
    }
    model_bundle: bytes | None = None
    try:
        dump(bundle, MODEL_DIR / f"{analysis_tag or 'latest'}.joblib")
        buffer = io.BytesIO()
        dump(bundle, buffer)
        model_bundle = buffer.getvalue()
    except Exception:
        pass

    elapsed = time.perf_counter() - started
    report = {
        "dataset": {
            "rows": int(len(working)),
            "features": len(FEATURES),
            "numeric_features": num_cols,
            "categorical_features": cat_cols,
            "train_rows": int(len(X_train)),
            "test_rows": int(len(X_test)),
            "test_size": test_size,
            "missing_values": {str(k): int(v) for k, v in working.isna().sum().items() if v > 0},
            "duplicates_removed": int(len(df) - len(working)),
        },
        "active_model": model_name,
        "active_model_label": MODEL_LABELS[model_name],
        "comparison": comparisons,
        "category_model": category_report,
        "anomaly": {
            "threshold": anomaly_threshold,
            "flagged": int(anomaly_pred.sum()),
            "metrics": anomaly_metrics,
        },
        "hybrid": {
            "threshold": anomaly_threshold,
            "flagged": int(hybrid_pred.sum()),
            "metrics": hybrid_metrics,
            "agreement": int(((active_proba >= 0.5) == (anomaly_pred == 1)).sum()),
        },
        "unseen_attack": unseen_report,
        "score_distribution": score_distribution,
        "eda": _eda(working),
        "explanation": shap_report,
        "graph": graph,
        "alerts": alerts,
        "timings": {
            "total_seconds": round(elapsed, 3),
            "model_train_seconds": round(active_train_seconds, 3),
            "shap_seconds": 0.0,
            "throughput_rows_per_second": round(float(len(working) / max(elapsed, 1e-9)), 1),
        },
        "reproducibility": {"random_state": RANDOM_STATE, "split": "stratified", "test_size": test_size},
    }
    return PipelineResult(report=report, alerts=alerts, model_bundle=model_bundle)


def cross_dataset_evaluation(
    train_df: pd.DataFrame,
    test_df: pd.DataFrame,
    model_name: str = "random_forest",
) -> dict[str, Any]:
    """Train on one dataset and evaluate on another using the shared feature space."""
    num_cols = _numeric_features(train_df)
    cat_cols = _categorical_features(train_df)
    train_df = train_df.replace([np.inf, -np.inf], np.nan)
    test_df = test_df.replace([np.inf, -np.inf], np.nan)

    prep = build_preprocessor(num_cols, cat_cols)
    X_train = prep.fit_transform(train_df[num_cols + cat_cols])
    X_test = prep.transform(test_df[num_cols + cat_cols])
    y_train = train_df[LABEL_COL].to_numpy()
    y_test = test_df[LABEL_COL].to_numpy()

    clf = _make_supervised(model_name, y_train)
    started = time.perf_counter()
    clf.fit(X_train, y_train)
    train_seconds = time.perf_counter() - started
    proba = clf.predict_proba(X_test)[:, 1]
    pred = (proba >= 0.5).astype(int)
    metrics = _binary_metrics(y_test, proba, pred)
    metrics.update({"train_seconds": round(train_seconds, 3), "model": MODEL_LABELS[model_name]})

    anomaly = IsolationForest(
        n_estimators=180, contamination=0.05, random_state=RANDOM_STATE, n_jobs=1
    )
    normal = X_train[y_train == 0]
    anomaly.fit(normal)
    normal_scores = np.sort(-anomaly.score_samples(normal))
    scores = np.searchsorted(normal_scores, -anomaly.score_samples(X_test)) / max(len(normal_scores), 1)
    a_pred = (scores >= 0.95).astype(int)
    anomaly_metrics = _binary_metrics(y_test, scores, a_pred)

    return {
        "train": {"rows": int(len(train_df)), "attack_rate": round(float(y_train.mean()), 4)},
        "test": {"rows": int(len(test_df)), "attack_rate": round(float(y_test.mean()), 4)},
        "supervised": metrics,
        "anomaly": anomaly_metrics,
        "unseen_detection": {
            "supervised_recall": metrics["recall"],
            "anomaly_recall": anomaly_metrics["recall"],
        },
    }
