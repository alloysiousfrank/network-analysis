"""Live traffic monitoring.

Two modes are supported:

* ``zeek``  - tail a Zeek ``conn.log`` (TSV with ``#fields`` header or JSON
  lines) written by an authorised capture on a test network.
* ``simulate`` - generate realistic flows in process, so the live pipeline can
  be demonstrated without root access or a capture interface.

Each flow is mapped onto the same canonical feature schema used for training,
scored by the saved supervised model and the Isolation Forest, and stored as a
live event. Suspicious events become real-time investigation alerts.
"""
from __future__ import annotations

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

from ..config import MODEL_DIR
from ..database import SessionLocal
from ..models import LiveEvent
from .dataset import (
    CANONICAL_CATEGORICAL,
    CANONICAL_NUMERIC,
    UNSW_PROFILES,
    _profile_rows,
)

DEFAULT_ZEEK_FIELDS = [
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
    "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state",
    "local_orig", "local_resp", "missed_bytes", "history", "orig_pkts",
    "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tunnel_parents",
]

SUSPICIOUS_PRIORITIES = ("critical", "high", "medium", "low")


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


def _number(value: Any, default: float = 0.0) -> float:
    try:
        result = float(value)
        return result if np.isfinite(result) else default
    except (TypeError, ValueError):
        return default


def zeek_record_to_row(record: dict[str, Any]) -> dict[str, Any]:
    """Map a Zeek connection record onto the canonical feature row."""
    duration = _number(record.get("duration"))
    src_bytes = _number(record.get("orig_bytes"))
    dst_bytes = _number(record.get("resp_bytes"))
    src_pkts = _number(record.get("orig_pkts"))
    dst_pkts = _number(record.get("resp_pkts"))
    total_bytes = src_bytes + dst_bytes
    rate = total_bytes / duration if duration > 0 else 0.0
    pkt_count = src_pkts + dst_pkts
    proto = str(record.get("proto", "tcp")).lower()
    if proto not in ("tcp", "udp", "icmp"):
        proto = "tcp"
    return {
        "duration": round(duration, 4),
        "src_pkts": int(src_pkts),
        "dst_pkts": int(dst_pkts),
        "src_bytes": int(src_bytes),
        "dst_bytes": int(dst_bytes),
        "rate": round(rate, 3),
        "src_ttl": 62,
        "dst_ttl": 62,
        "src_load": round(src_bytes / duration if duration > 0 else 0.0, 2),
        "dst_load": round(dst_bytes / duration if duration > 0 else 0.0, 2),
        "src_jitter": 0.0,
        "dst_jitter": 0.0,
        "pkt_size_mean": round(total_bytes / pkt_count, 2) if pkt_count else 0.0,
        "srv_count": 1,
        "dst_count": 1,
        "src_count": 1,
        "protocol": proto,
        "service": str(record.get("service", "-") or "-"),
        "state": str(record.get("conn_state", "CON") or "CON"),
        "src_ip": str(record.get("id.orig_h", record.get("orig_h", "unknown"))),
        "dst_ip": str(record.get("id.resp_h", record.get("resp_h", "unknown"))),
    }


def simulated_row(rng: np.random.Generator) -> dict[str, Any]:
    """Create one realistic flow for the live demo."""
    categories = [
        "Normal", "Normal", "Normal", "Normal", "Normal",
        "DoS", "Exploits", "Fuzzers", "Reconnaissance", "Backdoor", "Generic",
    ]
    category = str(rng.choice(categories))
    row = _profile_rows(rng, [category], UNSW_PROFILES)[0]
    if row["label"] == 1:
        row["src_ip"] = f"10.0.0.{int(rng.integers(18, 26))}"
        row["dst_ip"] = f"10.0.1.{int(rng.integers(1, 26))}"
    else:
        row["src_ip"] = f"10.0.0.{int(rng.integers(1, 15))}"
        row["dst_ip"] = f"10.0.1.{int(rng.integers(1, 21))}"
    return row


class Scorer:
    """Load a trained analysis bundle and score live flows."""

    def __init__(self, bundle_path: Path):
        bundle = joblib.load(bundle_path)
        self.preprocessor = bundle["preprocessor"]
        self.model = bundle["model"]
        self.anomaly_model = bundle["anomaly_model"]
        self.category_model = bundle.get("category_model")
        self.normal_scores = np.sort(np.asarray(bundle.get("normal_scores", []), dtype=float))
        self.model_name = bundle.get("model_name", "random_forest")
        self.threshold = 0.95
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
            category = "Unseen / unusual behaviour"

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
        return {
            "score": round(probability, 4),
            "anomaly_score": round(anomaly_score, 4),
            "attack_cat": category,
            "priority": priority,
            "suspicious": suspicious,
            "reason": reason,
        }


class LiveMonitor:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._events: deque[dict[str, Any]] = deque(maxlen=400)
        self._rng = np.random.default_rng()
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

    def start(
        self,
        mode: str,
        path: str | None,
        interval_ms: int,
        threshold: float,
        analysis_id: int | None,
        bundle_path: Path,
    ) -> dict[str, Any]:
        self.stop()
        if mode == "zeek":
            if not path:
                raise ValueError("A Zeek conn.log path is required in zeek mode.")
            log_path = Path(path).expanduser()
            if not log_path.exists() or not log_path.is_file():
                raise ValueError(f"Zeek log not found: {log_path}")
        else:
            log_path = None

        scorer = Scorer(bundle_path)
        self._stop = threading.Event()
        with self._lock:
            self._events.clear()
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
                    if mode == "simulate":
                        row = simulated_row(self._rng)
                        processed_any = True
                    elif handle is not None:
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
                if not processed_any:
                    self._stop.wait(interval)
                else:
                    self._stop.wait(interval)
        finally:
            if handle is not None:
                handle.close()

    def _record(self, row: dict[str, Any], result: dict[str, Any], mode: str) -> None:
        event = {
            "id": 0,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_ip": str(row.get("src_ip", "unknown")),
            "dst_ip": str(row.get("dst_ip", "unknown")),
            "protocol": str(row.get("protocol", "")),
            "service": str(row.get("service", "")),
            "src_bytes": int(row.get("src_bytes", 0)),
            "dst_bytes": int(row.get("dst_bytes", 0)),
            "duration": float(row.get("duration", 0.0)),
            "score": result["score"],
            "anomaly_score": result["anomaly_score"],
            "attack_cat": result["attack_cat"],
            "priority": result["priority"],
            "suspicious": result["suspicious"],
            "reason": result["reason"],
            "source": mode,
        }
        with self._lock:
            self._counter += 1
            event["id"] = self._counter
            self._events.append(event)
            self._state["processed"] += 1
            if result["suspicious"]:
                self._state["suspicious"] += 1
            self._state["last_event"] = event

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
                source=mode,
            ))
            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()


monitor = LiveMonitor()
