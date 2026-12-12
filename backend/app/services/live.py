"""Real live traffic monitoring from Zeek ``conn.log`` records.

The monitor accepts only real Zeek output: a TSV file with a ``#fields``
header, JSON lines, or lines posted by the agent script. Each flow is mapped
onto the same canonical feature schema used for training, scored by the saved
supervised model and the Isolation Forest, and stored as a live event.
Suspicious events become investigation alerts. Missing Zeek fields stay
missing; the trained preprocessor imputes them.
"""
from __future__ import annotations

import io
import json
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from scipy import stats as scipy_stats

from ..database import SessionLocal
from ..models import LiveEvent
from .dataset import CANONICAL_CATEGORICAL, CANONICAL_NUMERIC
from .mitre import UNSEEN_CATEGORY, mitre_for
from .pipeline import FEATURE_LABELS, _evidence_for, _narrative

DEFAULT_ZEEK_FIELDS = [
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
    "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state",
    "local_orig", "local_resp", "missed_bytes", "history", "orig_pkts",
    "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tunnel_parents",
]


def parse_zeek_fields(line: str) -> list[str] | None:
    """Parse a Zeek ``#fields`` header line."""
    if not line.startswith("#fields"):
        return None
    return line.strip().split("\t")[1:]


def parse_zeek_line(line: str, fields: list[str] | None = None) -> dict[str, str] | None:
    """Parse one Zeek conn.log line (TSV or JSON). Returns None for comments."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if line.startswith("{"):
        try:
            return {str(k): str(v) for k, v in json.loads(line).items()}
        except json.JSONDecodeError:
            return None
    columns = fields or DEFAULT_ZEEK_FIELDS
    parts = line.split("\t")
    if len(parts) < 7:
        return None
    return {columns[i]: parts[i] for i in range(min(len(columns), len(parts)))}


def _optional_number(value: Any) -> float:
    """Return a real number, or NaN when Zeek wrote '-' or nothing."""
    if value is None:
        return float("nan")
    text = str(value).strip()
    if text in ("", "-", "nan", "None"):
        return float("nan")
    try:
        result = float(text)
        return result if np.isfinite(result) else float("nan")
    except (TypeError, ValueError):
        return float("nan")


def zeek_record_to_row(record: dict[str, Any]) -> dict[str, Any]:
    """Map a real Zeek connection record onto the canonical feature row.

    Zeek does not export TTL, jitter or connection counts. Those fields are
    left as NaN and imputed by the trained preprocessor. No value is invented.
    """
    duration = _optional_number(record.get("duration"))
    src_bytes = _optional_number(record.get("orig_bytes"))
    dst_bytes = _optional_number(record.get("resp_bytes"))
    src_pkts = _optional_number(record.get("orig_pkts"))
    dst_pkts = _optional_number(record.get("resp_pkts"))
    total_bytes = src_bytes + dst_bytes
    pkt_count = src_pkts + dst_pkts
    rate = total_bytes / duration if duration and duration > 0 else float("nan")
    proto = str(record.get("proto", "unknown")).strip().lower() or "unknown"
    service = str(record.get("service", "-") or "-").strip().lower()
    state = str(record.get("conn_state", "unknown") or "unknown").strip()
    return {
        "duration": duration,
        "src_pkts": src_pkts,
        "dst_pkts": dst_pkts,
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "rate": rate,
        "src_ttl": float("nan"),
        "dst_ttl": float("nan"),
        "src_load": src_bytes / duration if duration and duration > 0 else float("nan"),
        "dst_load": dst_bytes / duration if duration and duration > 0 else float("nan"),
        "src_jitter": float("nan"),
        "dst_jitter": float("nan"),
        "pkt_size_mean": total_bytes / pkt_count if pkt_count and pkt_count > 0 else float("nan"),
        "srv_count": float("nan"),
        "dst_count": float("nan"),
        "src_count": float("nan"),
        "protocol": proto,
        "service": service,
        "state": state,
        "src_ip": str(record.get("id.orig_h", record.get("orig_h", "unknown"))),
        "dst_ip": str(record.get("id.resp_h", record.get("resp_h", "unknown"))),
    }


class Scorer:
    """Load a trained analysis bundle and score live flows."""

    def __init__(self, bundle_source: Path | str | bytes):
        if isinstance(bundle_source, (bytes, bytearray)):
            bundle = joblib.load(io.BytesIO(bundle_source))
        else:
            bundle = joblib.load(bundle_source)
        self.preprocessor = bundle["preprocessor"]
        self.model = bundle["model"]
        self.anomaly_model = bundle["anomaly_model"]
        self.category_model = bundle.get("category_model")
        self.normal_scores = np.sort(np.asarray(bundle.get("normal_scores", []), dtype=float))
        self.baseline_stats = bundle.get("baseline_stats", {}) or {}
        self.model_name = bundle.get("model_name", "random_forest")
        self.columns = [c for c in CANONICAL_NUMERIC + CANONICAL_CATEGORICAL]

    def score(self, row: dict[str, Any], threshold: float) -> dict[str, Any]:
        frame = pd.DataFrame([row])
        features = frame[self.columns]
        transformed = self.preprocessor.transform(features)
        probability = float(self.model.predict_proba(transformed)[0, 1])
        raw_score = float(-self.anomaly_model.score_samples(transformed)[0])
        if len(self.normal_scores):
            anomaly_score = float(np.searchsorted(self.normal_scores, raw_score) / len(self.normal_scores))
        else:
            anomaly_score = 0.0

        category = "Normal"
        if probability >= 0.5 and self.category_model is not None:
            try:
                category = str(self.category_model.predict(transformed)[0])
            except Exception:
                category = "Attack"
        elif anomaly_score >= threshold:
            category = UNSEEN_CATEGORY

        if probability >= 0.9:
            priority = "critical"
        elif probability >= 0.7 or (probability >= 0.5 and anomaly_score >= threshold):
            priority = "high"
        elif probability >= 0.5:
            priority = "medium"
        elif anomaly_score >= threshold:
            priority = "low"
        else:
            priority = "normal"

        suspicious = probability >= 0.5 or anomaly_score >= threshold
        reason = (
            f"Supervised model: {probability:.0%} attack probability"
            if probability >= 0.5
            else (
                f"Anomaly score {anomaly_score:.2f} above threshold {threshold:.2f}"
                if suspicious
                else "Within learned normal behaviour"
            )
        )
        evidence: list[dict[str, Any]] = []
        narrative = "Within learned normal behaviour."
        technique, tactic = "", ""
        if suspicious:
            evidence = _evidence_for(pd.Series(row), list(self.baseline_stats), self.baseline_stats)
            technique, tactic = mitre_for(category)
            narrative = _narrative(evidence, category, tactic)
        return {
            "score": round(probability, 4),
            "anomaly_score": round(anomaly_score, 4),
            "attack_cat": category,
            "priority": priority,
            "suspicious": suspicious,
            "reason": reason,
            "mitre_technique": technique,
            "mitre_tactic": tactic,
            "narrative": narrative,
            "evidence": evidence,
        }


class LiveMonitor:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._events: deque[dict[str, Any]] = deque(maxlen=400)
        self._feature_rows: deque[dict[str, float]] = deque(maxlen=200)
        self._scorer: Scorer | None = None
        self._counter = 0
        self._state: dict[str, Any] = {
            "running": False,
            "mode": None,
            "path": None,
            "analysis_id": None,
            "threshold": 0.95,
            "started_at": None,
            "processed": 0,
            "suspicious": 0,
            "last_event": None,
            "error": None,
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._state)

    def recent(self, limit: int = 50, since_id: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            events = [event for event in self._events if event["id"] > since_id]
        return sorted(events, key=lambda item: item["id"])[-limit:]

    def drift(self) -> dict[str, Any]:
        """Compare recent live features with training quantiles (PSI)."""
        scorer = self._scorer
        with self._lock:
            rows = list(self._feature_rows)
        if scorer is None or not scorer.baseline_stats:
            return {"status": "unavailable", "window": len(rows), "features": [], "verdict": "Start an analysis with the current version to enable drift detection."}
        if len(rows) < 30:
            return {
                "status": "insufficient",
                "window": len(rows),
                "features": [],
                "verdict": f"Need at least 30 live flows ({len(rows)} collected).",
            }
        features: list[dict[str, Any]] = []
        for column, stats in scorer.baseline_stats.items():
            edges = np.unique(np.asarray(stats.get("quantiles", []), dtype=float))
            if len(edges) < 3:
                continue
            values = np.array([float(row.get(column, np.nan)) for row in rows], dtype=float)
            values = values[np.isfinite(values)]
            if len(values) < 20:
                continue
            clipped = np.clip(values, edges[0], np.nextafter(edges[-1], -np.inf))
            actual, _ = np.histogram(clipped, bins=edges)
            shares = (actual + 1e-6) / (len(values) + 1e-6 * len(actual))
            expected = np.full(len(actual), 1.0 / len(actual))
            psi = float(np.sum((shares - expected) * np.log(shares / expected)))
            sample = np.asarray(stats.get("sample", []), dtype=float)
            sample = sample[np.isfinite(sample)]
            if len(sample) >= 30:
                ks = scipy_stats.ks_2samp(values, sample)
                effect = float(ks.statistic)
                p_value = float(ks.pvalue)
            else:
                effect, p_value = 0.0, 1.0
            if p_value < 0.01 and effect >= 0.20:
                verdict = "shifted"
            elif p_value < 0.05 or effect >= 0.12:
                verdict = "watch"
            else:
                verdict = "stable"
            features.append({
                "feature": column,
                "label": FEATURE_LABELS.get(column, column.replace("_", " ").capitalize()),
                "psi": round(psi, 4),
                "ks_statistic": round(effect, 4),
                "p_value": round(p_value, 5),
                "status": verdict,
            })
        features.sort(key=lambda item: item["psi"], reverse=True)
        levels = [item["status"] for item in features]
        overall = "shifted" if "shifted" in levels else "watch" if "watch" in levels else "stable"
        return {
            "status": "ok",
            "window": len(rows),
            "features": features[:6],
            "overall_psi": round(features[0]["psi"], 4) if features else 0.0,
            "verdict": {
                "stable": "Live traffic matches the training distribution.",
                "watch": "Some features are drifting. Watch the next flows.",
                "shifted": "Live traffic differs from training. Retrain with recent data.",
            }[overall],
            "level": overall,
        }

    def start(
        self,
        mode: str,
        path: str | None,
        interval_ms: int,
        threshold: float,
        analysis_id: int | None,
        bundle_source: Path | str | bytes,
    ) -> dict[str, Any]:
        self.stop()
        if mode != "zeek":
            raise ValueError("Only real Zeek conn.log monitoring is supported.")
        if not path:
            raise ValueError("A Zeek conn.log path is required.")
        log_path = Path(path).expanduser()
        if not log_path.exists() or not log_path.is_file():
            raise ValueError(f"Zeek log not found: {log_path}")

        scorer = Scorer(bundle_source)
        self._stop = threading.Event()
        with self._lock:
            self._events.clear()
            self._feature_rows.clear()
            self._scorer = scorer
            self._state.update({
                "running": True,
                "mode": mode,
                "path": str(log_path) if log_path else None,
                "analysis_id": analysis_id,
                "threshold": threshold,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "processed": 0,
                "suspicious": 0,
                "last_event": None,
                "error": None,
            })
        self._thread = threading.Thread(
            target=self._loop,
            args=(scorer, mode, log_path, max(interval_ms, 200) / 1000.0, threshold),
            daemon=True,
            name="netsentry-live-monitor",
        )
        self._thread.start()
        return self.status()

    def ingest(
        self,
        lines: list[str],
        analysis_id: int,
        threshold: float,
        bundle_source: Path | str | bytes,
        source: str = "zeek-upload",
    ) -> dict[str, Any]:
        """Score real Zeek lines posted by the dashboard or the agent script."""
        self.stop()
        scorer = Scorer(bundle_source)
        fields: list[str] | None = None
        processed = 0
        suspicious = 0
        with self._lock:
            self._events.clear()
            self._feature_rows.clear()
            self._scorer = scorer
            self._state.update({
                "running": False,
                "mode": "zeek",
                "path": None,
                "analysis_id": analysis_id,
                "threshold": threshold,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "processed": 0,
                "suspicious": 0,
                "last_event": None,
                "error": None,
            })
        for line in lines:
            fields = parse_zeek_fields(line) or fields
            record = parse_zeek_line(line, fields)
            if record is None:
                continue
            row = zeek_record_to_row(record)
            try:
                result = scorer.score(row, threshold)
            except Exception as exc:
                with self._lock:
                    self._state["error"] = f"Scoring error: {exc}"
                continue
            self._record(row, result, source)
            processed += 1
            if result["suspicious"]:
                suspicious += 1
        return {
            "processed": processed,
            "suspicious": suspicious,
            "analysis_id": analysis_id,
            "source": source,
        }

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=3)
        self._thread = None
        with self._lock:
            self._state["running"] = False
        return self.status()

    def _loop(
        self,
        scorer: Scorer,
        mode: str,
        log_path: Path | None,
        interval: float,
        threshold: float,
    ) -> None:
        fields: list[str] | None = None
        handle = None
        if mode == "zeek" and log_path is not None:
            try:
                handle = open(log_path, "r", encoding="utf-8", errors="replace")
            except OSError as exc:
                with self._lock:
                    self._state["error"] = str(exc)
                    self._state["running"] = False
                return

        try:
            while not self._stop.is_set():
                processed_any = False
                for _ in range(3):
                    if self._stop.is_set():
                        break
                    row = None
                    if handle is not None:
                        line = handle.readline()
                        if not line:
                            break
                        fields = parse_zeek_fields(line) or fields
                        record = parse_zeek_line(line, fields)
                        if record is None:
                            continue
                        row = zeek_record_to_row(record)
                        processed_any = True
                    if row is None:
                        continue
                    try:
                        result = scorer.score(row, threshold)
                    except Exception as exc:  # keep the monitor alive on bad data
                        with self._lock:
                            self._state["error"] = f"Scoring error: {exc}"
                        continue
                    self._record(row, result, mode)
                self._stop.wait(interval)
        finally:
            if handle is not None:
                handle.close()

    def _record(self, row: dict[str, Any], result: dict[str, Any], mode: str) -> None:
        def safe_int(value: Any) -> int:
            try:
                number = float(value)
                return int(number) if np.isfinite(number) else 0
            except (TypeError, ValueError):
                return 0

        def safe_float(value: Any) -> float:
            try:
                number = float(value)
                return number if np.isfinite(number) else 0.0
            except (TypeError, ValueError):
                return 0.0

        event = {
            "id": 0,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_ip": str(row.get("src_ip", "unknown")),
            "dst_ip": str(row.get("dst_ip", "unknown")),
            "protocol": str(row.get("protocol", "")),
            "service": str(row.get("service", "")),
            "src_bytes": safe_int(row.get("src_bytes")),
            "dst_bytes": safe_int(row.get("dst_bytes")),
            "duration": safe_float(row.get("duration")),
            "score": result["score"],
            "anomaly_score": result["anomaly_score"],
            "attack_cat": result["attack_cat"],
            "priority": result["priority"],
            "suspicious": result["suspicious"],
            "reason": result["reason"],
            "mitre_technique": result["mitre_technique"],
            "mitre_tactic": result["mitre_tactic"],
            "narrative": result["narrative"],
            "source": mode,
        }
        features = {}
        for column in CANONICAL_NUMERIC:
            try:
                value = float(row.get(column, np.nan))
            except (TypeError, ValueError):
                value = float("nan")
            if np.isfinite(value):
                features[column] = value
        with self._lock:
            self._counter += 1
            event["id"] = self._counter
            self._events.append(event)
            self._feature_rows.append(features)
            self._state["processed"] += 1
            if result["suspicious"]:
                self._state["suspicious"] += 1
            self._state["last_event"] = event
            analysis_id = self._state.get("analysis_id")

        db = SessionLocal()
        try:
            db.add(LiveEvent(
                src_ip=event["src_ip"],
                dst_ip=event["dst_ip"],
                protocol=event["protocol"],
                service=event["service"],
                src_bytes=event["src_bytes"],
                dst_bytes=event["dst_bytes"],
                duration=event["duration"],
                score=event["score"],
                anomaly_score=event["anomaly_score"],
                attack_cat=event["attack_cat"],
                priority=event["priority"],
                suspicious=event["suspicious"],
                reason=event["reason"],
                mitre_technique=event["mitre_technique"],
                mitre_tactic=event["mitre_tactic"],
                narrative=event["narrative"],
                source=mode,
                analysis_id=analysis_id,
            ))
            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()


monitor = LiveMonitor()
