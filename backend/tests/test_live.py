from pathlib import Path

import numpy as np

from app.services.dataset import CANONICAL_CATEGORICAL, CANONICAL_NUMERIC
from app.services.live import parse_zeek_fields, parse_zeek_line, zeek_record_to_row

LOG = Path(__file__).parent / "data" / "zeek_conn.log"


def real_lines() -> list[str]:
    return LOG.read_text(encoding="utf-8").splitlines()


def test_real_zeek_header_and_tsv_line():
    lines = real_lines()
    header = next(line for line in lines if line.startswith("#fields"))
    fields = parse_zeek_fields(header)
    assert fields is not None and fields[2] == "id.orig_h"

    data_line = next(line for line in lines if line and not line.startswith("#"))
    record = parse_zeek_line(data_line, fields)
    assert record is not None
    assert record["id.orig_h"] == "141.142.220.235"
    assert record["proto"] == "tcp"

    row = zeek_record_to_row(record)
    assert row["src_ip"] == "141.142.220.235"
    assert row["dst_ip"] == "199.233.217.249"
    assert row["src_bytes"] == 0
    assert row["dst_bytes"] == 342
    assert row["src_pkts"] == 4
    assert row["protocol"] == "tcp"
    assert set(CANONICAL_NUMERIC + CANONICAL_CATEGORICAL).issubset(row)
    # Zeek does not export these fields. They must stay missing, not invented.
    for field in ("src_ttl", "dst_ttl", "src_jitter", "dst_jitter", "srv_count", "dst_count", "src_count"):
        assert np.isnan(row[field])


def test_zeek_json_line_from_real_values():
    line = (
        '{"id.orig_h": "141.142.220.235", "id.resp_h": "199.233.217.249", '
        '"proto": "tcp", "service": "ftp", "orig_bytes": 180, "resp_bytes": 3146, '
        '"orig_pkts": 38, "resp_pkts": 25, "duration": 38.055625, "conn_state": "SF"}'
    )
    row = zeek_record_to_row(parse_zeek_line(line))
    assert row["src_ip"] == "141.142.220.235"
    assert row["protocol"] == "tcp"
    assert row["src_bytes"] == 180
    assert row["dst_bytes"] == 3146
    assert row["state"] == "SF"
