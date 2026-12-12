"""Dataset loading, validation and demo-data generation.

The real UNSW-NB15 and CICIDS2017 files are not redistributed with this
project. If a real file is uploaded, its columns are mapped onto the shared
canonical schema so both datasets use the same feature space.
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

# Aliases for the official UNSW-NB15 / CICIDS2017 column names (normalised).
ALIASES: dict[str, str] = {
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
    "sttl": "src_ttl",
    "dttl": "dst_ttl",
    "flowiatsmean": "src_load",
    "sload": "src_load",
    "dload": "dst_load",
    "flowiatstd": "src_jitter",
    "sjit": "src_jitter",
    "djit": "dst_jitter",
    "packetlengthmean": "pkt_size_mean",
    "smean": "pkt_size_mean",
    "ctdstltm": "dst_count",
    "ctsrcsrc": "src_count",
    "ctsrcsrvsrc": "srv_count",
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

CICIDS_ATTACK_CATEGORIES = [
    "DoS", "DDoS", "Brute Force", "Web Attack", "Bot", "Infiltration", "PortScan",
]

DEMO_ATTACKS = ["DoS", "Exploits", "Fuzzers", "Reconnaissance", "Backdoor", "Generic"]


def _norm(name: str) -> str:
    return "".join(ch for ch in str(name).lower() if ch.isalnum())


def _synthetic_ips(rng: np.random.Generator, n: int, prefix: str) -> list[str]:
    hosts = [f"{prefix}.{i}" for i in range(1, 26)]
    return [hosts[rng.integers(0, len(hosts))] for _ in range(n)]


UNSW_PROFILES: dict[str, dict] = {
    "Normal": dict(
        dur=(0.2, 3.0), pkts=(2, 26), dpkts=(1, 18), rate=(4, 240),
        bpp=(55, 145), ttl=[62, 254], load=(1e2, 8e5), jitter=(0, 6),
        srv=(1, 5), dstc=(1, 28), srcc=(1, 18),
        proto=["tcp", "udp", "icmp"], p=[0.75, 0.22, 0.03],
        service=["http", "dns", "ftp", "smtp", "ssh", "-"], sp=[0.36, 0.22, 0.08, 0.1, 0.08, 0.16],
        state=["FIN", "CON", "INT", "REQ", "RST"], stp=[0.55, 0.3, 0.05, 0.05, 0.05],
    ),
    "DoS": dict(
        dur=(0.02, 0.55), pkts=(70, 380), dpkts=(0, 9), rate=(500, 2800),
        bpp=(60, 110), ttl=[31, 62], load=(2e4, 9e6), jitter=(4, 30),
        srv=(1, 3), dstc=(5, 40), srcc=(45, 190),
        proto=["tcp", "udp"], p=[0.85, 0.15],
        service=["http", "dns", "-"], sp=[0.55, 0.3, 0.15],
        state=["CON", "REQ", "INT"], stp=[0.5, 0.3, 0.2],
    ),
    "Exploits": dict(
        dur=(0.6, 6.5), pkts=(6, 38), dpkts=(3, 28), rate=(40, 520),
        bpp=(120, 320), ttl=[31, 62], load=(1e4, 8e6), jitter=(2, 14),
        srv=(2, 9), dstc=(1, 20), srcc=(1, 14),
        proto=["tcp"], p=[1.0],
        service=["http", "ftp", "smtp", "ssh"], sp=[0.5, 0.2, 0.2, 0.1],
        state=["FIN", "CON", "REQ"], stp=[0.45, 0.35, 0.2],
    ),
    "Fuzzers": dict(
        dur=(0.15, 2.0), pkts=(3, 20), dpkts=(1, 10), rate=(15, 220),
        bpp=(30, 75), ttl=[62, 254], load=(1e2, 3e5), jitter=(6, 26),
        srv=(1, 4), dstc=(3, 30), srcc=(2, 25),
        proto=["tcp", "udp"], p=[0.7, 0.3],
        service=["http", "dns", "-"], sp=[0.4, 0.3, 0.3],
        state=["INT", "REQ", "RST", "FIN"], stp=[0.4, 0.3, 0.2, 0.1],
    ),
    "Reconnaissance": dict(
        dur=(0.01, 0.35), pkts=(1, 5), dpkts=(0, 3), rate=(180, 1400),
        bpp=(35, 70), ttl=[31, 62, 254], load=(1e2, 4e5), jitter=(0, 4),
        srv=(1, 2), dstc=(25, 110), srcc=(3, 30),
        proto=["tcp", "udp", "icmp"], p=[0.6, 0.3, 0.1],
        service=["-", "http", "dns"], sp=[0.7, 0.2, 0.1],
        state=["REQ", "RST", "INT"], stp=[0.5, 0.3, 0.2],
    ),
    "Backdoor": dict(
        dur=(1.5, 12.0), pkts=(3, 16), dpkts=(2, 12), rate=(1, 65),
        bpp=(40, 90), ttl=[62, 254], load=(1e2, 2e5), jitter=(0, 7),
        srv=(1, 3), dstc=(1, 12), srcc=(1, 9),
        proto=["tcp"], p=[1.0],
        service=["ssh", "smtp", "-"], sp=[0.4, 0.3, 0.3],
        state=["FIN", "CON"], stp=[0.6, 0.4],
    ),
    "Generic": dict(
        dur=(0.3, 3.5), pkts=(12, 65), dpkts=(6, 45), rate=(120, 950),
        bpp=(50, 130), ttl=[62, 254], load=(2e4, 6e6), jitter=(9, 40),
        srv=(2, 12), dstc=(2, 35), srcc=(5, 70),
        proto=["tcp", "udp"], p=[0.8, 0.2],
        service=["http", "dns", "smtp", "-"], sp=[0.45, 0.25, 0.15, 0.15],
        state=["FIN", "CON", "INT"], stp=[0.5, 0.35, 0.15],
    ),
}

CICIDS_PROFILES: dict[str, dict] = {
    "Normal": dict(
        dur=(0.1, 3.5), pkts=(2, 32), dpkts=(1, 28), rate=(3, 300),
        bpp=(55, 170), ttl=[62, 254], load=(1e2, 2e6), jitter=(0, 9),
        srv=(1, 8), dstc=(1, 30), srcc=(1, 22),
        proto=["tcp", "udp"], p=[0.85, 0.15],
        service=["http", "dns", "https", "ssh", "-"], sp=[0.4, 0.2, 0.25, 0.05, 0.1],
        state=["FIN", "CON", "INT", "REQ"], stp=[0.5, 0.35, 0.1, 0.05],
    ),
    "DoS": dict(
        dur=(0.02, 0.7), pkts=(55, 320), dpkts=(0, 12), rate=(700, 3600),
        bpp=(60, 130), ttl=[31, 62], load=(3e4, 2e7), jitter=(5, 35),
        srv=(1, 4), dstc=(5, 40), srcc=(50, 220),
        proto=["tcp", "udp"], p=[0.8, 0.2],
        service=["http", "https", "-"], sp=[0.55, 0.3, 0.15],
        state=["CON", "REQ", "INT"], stp=[0.55, 0.3, 0.15],
    ),
    "DDoS": dict(
        dur=(0.01, 0.4), pkts=(80, 400), dpkts=(0, 8), rate=(1000, 4200),
        bpp=(60, 120), ttl=[31, 62], load=(4e4, 3e7), jitter=(6, 38),
        srv=(1, 3), dstc=(8, 50), srcc=(70, 250),
        proto=["tcp", "udp"], p=[0.75, 0.25],
        service=["http", "https", "dns"], sp=[0.5, 0.35, 0.15],
        state=["CON", "REQ", "INT"], stp=[0.5, 0.35, 0.15],
    ),
    "Brute Force": dict(
        dur=(0.4, 4.0), pkts=(8, 45), dpkts=(5, 35), rate=(250, 1100),
        bpp=(50, 95), ttl=[62, 254], load=(1e4, 4e6), jitter=(2, 12),
        srv=(3, 15), dstc=(1, 12), srcc=(25, 90),
        proto=["tcp"], p=[1.0],
        service=["ssh", "ftp", "http"], sp=[0.5, 0.3, 0.2],
        state=["FIN", "CON", "REQ"], stp=[0.45, 0.4, 0.15],
    ),
    "Web Attack": dict(
        dur=(0.3, 3.0), pkts=(6, 40), dpkts=(4, 32), rate=(40, 480),
        bpp=(90, 260), ttl=[62, 254], load=(1e4, 6e6), jitter=(3, 18),
        srv=(2, 10), dstc=(1, 15), srcc=(1, 12),
        proto=["tcp"], p=[1.0],
        service=["http", "https"], sp=[0.6, 0.4],
        state=["FIN", "CON"], stp=[0.55, 0.45],
    ),
    "Bot": dict(
        dur=(2.0, 14.0), pkts=(3, 18), dpkts=(2, 14), rate=(1, 55),
        bpp=(45, 85), ttl=[62, 254], load=(1e2, 2e5), jitter=(0, 6),
        srv=(1, 3), dstc=(1, 10), srcc=(1, 6),
        proto=["tcp", "udp"], p=[0.8, 0.2],
        service=["ssh", "http", "-"], sp=[0.45, 0.3, 0.25],
        state=["FIN", "CON"], stp=[0.6, 0.4],
    ),
    "Infiltration": dict(
        dur=(0.8, 8.0), pkts=(10, 55), dpkts=(6, 40), rate=(60, 500),
        bpp=(100, 300), ttl=[62, 254], load=(1e4, 9e6), jitter=(4, 22),
        srv=(2, 8), dstc=(1, 18), srcc=(2, 20),
        proto=["tcp"], p=[1.0],
        service=["http", "https", "ftp", "smtp"], sp=[0.35, 0.35, 0.15, 0.15],
        state=["FIN", "CON", "INT"], stp=[0.5, 0.35, 0.15],
    ),
    "PortScan": dict(
        dur=(0.005, 0.25), pkts=(1, 4), dpkts=(0, 2), rate=(300, 1800),
        bpp=(35, 65), ttl=[31, 62], load=(1e2, 3e5), jitter=(0, 3),
        srv=(1, 2), dstc=(30, 120), srcc=(3, 30),
        proto=["tcp", "udp"], p=[0.65, 0.35],
        service=["-", "http"], sp=[0.8, 0.2],
        state=["REQ", "RST"], stp=[0.6, 0.4],
    ),
}


def _profile_rows(rng: np.random.Generator, cats: list[str], profiles: dict[str, dict]) -> list[dict]:
    rows = []
    categories = list(profiles)
    for cat in cats:
        p = profiles[cat]
        dur = float(rng.uniform(*p["dur"]))
        spkts = int(rng.integers(*p["pkts"]))
        dpkts = int(rng.integers(*p["dpkts"]))
        bpp_s = float(rng.uniform(*p["bpp"]))
        bpp_d = float(rng.uniform(*p["bpp"]))
        # Multiplicative noise keeps categories overlapping instead of separable.
        noise = float(np.exp(rng.normal(0, 0.22)))
        rows.append({
            "duration": round(dur, 4),
            "src_pkts": spkts,
            "dst_pkts": dpkts,
            "src_bytes": int(max(0, spkts * bpp_s * noise)),
            "dst_bytes": int(max(0, dpkts * bpp_d * rng.uniform(0.8, 1.3))),
            "rate": round(float(rng.uniform(*p["rate"]) * rng.uniform(0.7, 1.3)), 3),
            "src_ttl": int(rng.choice(p["ttl"])),
            "dst_ttl": int(rng.choice([62, 254, 0])),
            "src_load": round(float(rng.uniform(*p["load"]) * noise), 2),
            "dst_load": round(float(rng.uniform(*p["load"]) * rng.uniform(0.5, 1.2)), 2),
            "src_jitter": round(float(rng.uniform(*p["jitter"]) * rng.uniform(0.6, 1.5)), 3),
            "dst_jitter": round(float(rng.uniform(*p["jitter"]) * rng.uniform(0.5, 1.3)), 3),
            "pkt_size_mean": round(float(rng.uniform(40, 180)), 2),
            "srv_count": int(rng.integers(*p["srv"])),
            "dst_count": int(rng.integers(*p["dstc"])),
            "src_count": int(rng.integers(*p["srcc"])),
            "protocol": str(rng.choice(p["proto"], p=p["p"])),
            "service": str(rng.choice(p["service"], p=p["sp"])),
            "state": str(rng.choice(p["state"], p=p["stp"])),
            "src_ip": None,
            "dst_ip": None,
            "label": int(cat != "Normal"),
            "attack_cat": cat,
        })
        # Corrupted labels: a small share is mislabelled to mimic real data noise.
        if rng.random() < 0.025:
            flipped = str(rng.choice([c for c in categories if c != cat]))
            rows[-1]["label"] = int(flipped != "Normal")
            rows[-1]["attack_cat"] = flipped
    return rows


def _assign_ips(df: pd.DataFrame, rng: np.random.Generator, src_prefix: str, dst_prefix: str) -> None:
    """Give attack flows a small set of sources so the graph has real structure."""
    src_ips, dst_ips = [], []
    for label in df["label"].to_numpy():
        if label == 1:
            src_ips.append(f"{src_prefix}.{int(rng.integers(18, 26))}")
            dst_ips.append(f"{dst_prefix}.{int(rng.integers(1, 26))}")
        else:
            src_ips.append(f"{src_prefix}.{int(rng.integers(1, 15))}")
            dst_ips.append(f"{dst_prefix}.{int(rng.integers(1, 21))}")
    df["src_ip"] = src_ips
    df["dst_ip"] = dst_ips


def generate_unsw_like(n: int = 6000, seed: int = 42) -> pd.DataFrame:
    """Generate realistic, UNSW-NB15-shaped synthetic traffic for the demo."""
    rng = np.random.default_rng(seed)
    n_attack = int(n * 0.4)
    cats = ["Normal"] * (n - n_attack) + list(rng.choice(DEMO_ATTACKS, n_attack))
    rng.shuffle(cats)
    df = pd.DataFrame(_profile_rows(rng, list(cats), UNSW_PROFILES))
    _assign_ips(df, rng, "10.0.0", "10.0.1")
    return df


def generate_cicids_like(n: int = 5000, seed: int = 7) -> pd.DataFrame:
    """Synthetic CICIDS2017-shaped traffic using the same canonical schema."""
    rng = np.random.default_rng(seed)
    n_attack = int(n * 0.34)
    cats = ["Normal"] * (n - n_attack) + list(rng.choice(CICIDS_ATTACK_CATEGORIES, n_attack))
    rng.shuffle(cats)
    df = pd.DataFrame(_profile_rows(rng, list(cats), CICIDS_PROFILES))
    _assign_ips(df, rng, "192.168.0", "172.16.0")
    return df


def _normalise_columns(df: pd.DataFrame) -> pd.DataFrame:
    renamed: dict[str, str] = {}
    for col in df.columns:
        key = _norm(col)
        if key in ALIASES:
            renamed[col] = ALIASES[key]
        elif key in {_norm(c) for c in FEATURES + META_COLUMNS + [LABEL_COL, CATEGORY_COL]}:
            renamed[col] = next(
                c for c in FEATURES + META_COLUMNS + [LABEL_COL, CATEGORY_COL]
                if _norm(c) == key
            )
    return df.rename(columns=renamed)


def normalize_dataset(df: pd.DataFrame) -> pd.DataFrame:
    """Map arbitrary UNSW/CICIDS CSV onto the canonical schema."""
    df = _normalise_columns(df.copy())
    out = pd.DataFrame(index=df.index)

    for col in CANONICAL_NUMERIC:
        out[col] = pd.to_numeric(df[col], errors="coerce") if col in df.columns else np.nan
    for col in CANONICAL_CATEGORICAL:
        out[col] = df[col].astype(str).str.lower() if col in df.columns else "unknown"
    for col in CANONICAL_META:
        out[col] = df[col].astype(str) if col in df.columns else "unknown"

    # Label handling: label_raw keeps original text for attack-category inference.
    raw = df["label_raw"].astype(str) if "label_raw" in df.columns else pd.Series("", index=df.index)
    if CATEGORY_COL in df.columns:
        out[CATEGORY_COL] = df[CATEGORY_COL].astype(str)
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
    return pd.read_csv(path)
