import numpy as np

from app.services.dataset import CANONICAL_CATEGORICAL, CANONICAL_NUMERIC
from app.services.live import (
    parse_zeek_fields,
    parse_zeek_line,
    simulated_row,
    zeek_record_to_row,
)

HEADER = (
    "#separator \\x09\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\t"
    "duration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\t"
    "missed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents"
)

ROW = (
    "1720000000.123\tC1\t10.0.0.5\t51515\t10.0.1.9\t80\ttcp\thttp\t0.42\t"
    "1200\t8400\tSF\t-\t-\t0\tShADadfF\t8\t1500\t10\t9000\t-"
)


def test_zeek_header_and_tsv_line():
    fields = parse_zeek_fields(HEADER.split("\n")[1])
    assert fields is not None and fields[2] == "id.orig_h"
    record = parse_zeek_line(ROW, fields)
    assert record["id.orig_h"] == "10.0.0.5"
    assert record["proto"] == "tcp"
    assert record["orig_bytes"] == "1200"

    row = zeek_record_to_row(record)
    assert row["src_ip"] == "10.0.0.5"
    assert row["dst_ip"] == "10.0.1.9"
    assert row["src_bytes"] == 1200
    assert row["src_pkts"] == 8
    assert row["protocol"] == "tcp"
    assert set(CANONICAL_NUMERIC + CANONICAL_CATEGORICAL).issubset(row)


def test_zeek_json_line():
    line = (
        '{"id.orig_h": "192.168.1.4", "id.resp_h": "8.8.8.8", "proto": "udp", '
        '"service": "dns", "orig_bytes": 90, "resp_bytes": 180, '
        '"orig_pkts": 2, "resp_pkts": 2, "duration": 0.1}'
    )
    row = zeek_record_to_row(parse_zeek_line(line))
    assert row["src_ip"] == "192.168.1.4"
    assert row["protocol"] == "udp"
    assert row["src_bytes"] == 90


def test_simulated_row_is_model_compatible():
    rng = np.random.default_rng(3)
    for _ in range(20):
        row = simulated_row(rng)
        assert set(CANONICAL_NUMERIC + CANONICAL_CATEGORICAL).issubset(row)
        assert row["protocol"] in ("tcp", "udp", "icmp")
        assert row["src_ip"].startswith("10.0.0.")
        assert row["dst_ip"].startswith("10.0.1.")
