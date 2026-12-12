"""Real dataset loading and canonical feature mapping.

The project does not generate traffic. It accepts the official UNSW-NB15 and
CICIDS2017 CSV files, or any CSV with the same columns, and maps them onto one
shared feature space. Missing values stay missing and are imputed by the
training pipeline; the loader never invents values.
"""
from __future__ import annotations

import io
from pathlib import Path

import numpy as np
import pandas as pd

from ..config import DATASET_DIR

CANONICAL_NUMERIC = [
    "duration", "src_pkts", "dst_pkts", "src_bytes", "dst_bytes", "rate",
    "src_ttl", "dst_ttl", "src_load", "dst_load", "src_jitter", "dst_jitter",
    "pkt_size_mean", "srv_count", "dst_count", "src_count",
]
CANONICAL_CATEGORICAL = ["protocol", "service", "state"]
CANONICAL_META = ["src_ip", "dst_ip"]
LABEL_COL = "label"
CATEGORY_COL = "attack_cat"

FEATURES = CANONICAL_NUMERIC + CANONICAL_CATEGORICAL
META_COLUMNS = CANONICAL_META

# Official UNSW-NB15 and CICIDS2017 column names, normalised to letters only.
ALIASES: dict[str, str] = {
    # Duration and packet/byte counters.
    "flowduration": "duration",
    "dur": "duration",
    "totalfwdpackets": "src_pkts",
    "totalbackwardpackets": "dst_pkts",
    "spkts": "src_pkts",
    "dpkts": "dst_pkts",
    "totallengthoffwdpackets": "src_bytes",
    "totallengthofbwdpackets": "dst_bytes",
    "sbytes": "src_bytes",
    "dbytes": "dst_bytes",
    "flowbytess": "rate",
    "rate": "rate",
    # Time-to-live and timing.
    "sttl": "src_ttl",
    "dttl": "dst_ttl",
    "flowiatsmean": "src_load",
    "sload": "src_load",
    "dload": "dst_load",
    "flowiatstd": "src_jitter",
    "sjit": "src_jitter",
    "djit": "dst_jitter",
    "bwdiatmean": "dst_load",
    "bwdiatstd": "dst_jitter",
    # Packet size and connection counts.
    "packetlengthmean": "pkt_size_mean",
    "fwdpacketlengthmean": "pkt_size_mean",
    "smean": "pkt_size_mean",
    "ctdstltm": "dst_count",
    "ctsrcsrc": "src_count",
    "ctsrcsrvsrc": "srv_count",
    "ctsrvsrc": "srv_count",
    "ctsrcltm": "src_count",
    "ctdstsrcltm": "dst_count",
    "ctsrcdportltm": "src_count",
    "ctdstsportltm": "dst_count",
    "ctsrcsrvltm": "srv_count",
    # Addresses and categories.
    "sourceip": "src_ip",
    "destinationip": "dst_ip",
    "srcip": "src_ip",
    "dstip": "dst_ip",
    "protocol": "protocol",
    "proto": "protocol",
    "service": "service",
    "state": "state",
    "label": "label_raw",
    "attackcat": "attack_cat",
    "attackcategory": "attack_cat",
}

PROTOCOL_NUMBERS = {"1": "icmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "51": "ah"}


def _norm(name: str) -> str:
    return "".join(ch for ch in str(name).lower() if ch.isalnum())


def _normalise_columns(df: pd.DataFrame) -> pd.DataFrame:
    canonical = {_norm(c): c for c in FEATURES + META_COLUMNS + [LABEL_COL, CATEGORY_COL]}
    renamed: dict[str, str] = {}
    used: set[str] = set()
    for col in df.columns:
        key = _norm(col)
        target = ALIASES.get(key) or canonical.get(key)
        # Real files often contain two columns for the same concept. Keep the
        # first one so the canonical frame never has duplicate column names.
        if target and target not in used:
            renamed[col] = target
            used.add(target)
    return df.rename(columns=renamed)


def normalize_dataset(df: pd.DataFrame) -> pd.DataFrame:
    """Map a real UNSW-NB15/CICIDS2017 CSV onto the canonical schema."""
    df = _normalise_columns(df.copy())
    out = pd.DataFrame(index=df.index)

    for col in CANONICAL_NUMERIC:
        out[col] = pd.to_numeric(df[col], errors="coerce") if col in df.columns else np.nan
    for col in CANONICAL_CATEGORICAL:
        out[col] = df[col].astype(str).str.strip().str.lower() if col in df.columns else "unknown"
    for col in CANONICAL_META:
        out[col] = df[col].astype(str).str.strip() if col in df.columns else "unknown"

    # CICIDS2017 sometimes stores the IP protocol as a number.
    if "protocol" in out.columns:
        out["protocol"] = out["protocol"].replace(PROTOCOL_NUMBERS)

    # Label handling: label_raw keeps the original text for category inference.
    raw = df["label_raw"].astype(str) if "label_raw" in df.columns else pd.Series("", index=df.index)
    if CATEGORY_COL in df.columns:
        out[CATEGORY_COL] = df[CATEGORY_COL].astype(str).str.strip()
    else:
        text = raw.str.strip()
        normal_mask = text.str.lower().isin(["0", "normal", "benign", "nan", ""])
        out[CATEGORY_COL] = np.where(normal_mask, "Normal", text.where(text != "", "Attack"))

    normal_names = {"normal", "benign", "0", "nan", ""}
    if LABEL_COL in df.columns:
        labels = pd.to_numeric(df[LABEL_COL], errors="coerce")
        out[LABEL_COL] = labels.fillna(0).astype(int).clip(0, 1)
    else:
        out[LABEL_COL] = (~out[CATEGORY_COL].str.lower().isin(normal_names)).astype(int)

    out[CATEGORY_COL] = np.where(
        out[LABEL_COL] == 0, "Normal", out[CATEGORY_COL].replace("", "Attack")
    )
    out = out.dropna(subset=[LABEL_COL])
    for col in CANONICAL_NUMERIC:
        out[col] = pd.to_numeric(out[col], errors="coerce")
    return out


def load_csv_bytes(raw: bytes) -> pd.DataFrame:
    try:
        df = pd.read_csv(io.BytesIO(raw))
    except UnicodeDecodeError:
        df = pd.read_csv(io.BytesIO(raw), encoding="latin-1")
    df.columns = [str(c).strip() for c in df.columns]
    return normalize_dataset(df)


def save_dataset(df: pd.DataFrame, filename: str) -> Path:
    DATASET_DIR.mkdir(parents=True, exist_ok=True)
    path = DATASET_DIR / filename
    df.to_csv(path, index=False)
    return path


def load_dataset(path: str) -> pd.DataFrame:
    try:
        return pd.read_csv(path)
    except UnicodeDecodeError:
        return pd.read_csv(path, encoding="latin-1")
