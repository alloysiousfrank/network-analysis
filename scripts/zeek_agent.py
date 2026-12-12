#!/usr/bin/env python3
"""Tail a real Zeek conn.log and stream new lines to NetSentry AI.

Use this on the machine that runs Zeek. It sends only real records that Zeek
wrote to the log. No traffic is generated.

Example:
    python scripts/zeek_agent.py \
      --api https://netsentry-api-xs0x.onrender.com \
      --analysis-id 1 \
      --log /opt/zeek/logs/current/conn.log
"""
from __future__ import annotations

import argparse
import json
import time
import urllib.error
import urllib.request
from pathlib import Path


def read_header(path: Path) -> list[str]:
    """Read the Zeek #fields header so TSV rows can be parsed by the API."""
    header: list[str] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith("#"):
                    header.append(line.rstrip("\n"))
                    if line.startswith("#fields"):
                        break
                else:
                    break
    except OSError:
        pass
    return header


def post(api: str, analysis_id: int, lines: list[str], threshold: float) -> dict:
    body = json.dumps({
        "analysis_id": analysis_id,
        "anomaly_threshold": threshold,
        "lines": lines,
    }).encode()
    request = urllib.request.Request(
        f"{api.rstrip('/')}/api/live/ingest/lines",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read().decode())


def main() -> None:
    parser = argparse.ArgumentParser(description="Stream real Zeek conn.log lines to NetSentry AI.")
    parser.add_argument("--api", required=True, help="API base URL")
    parser.add_argument("--analysis-id", type=int, required=True, help="Completed analysis ID")
    parser.add_argument("--log", default="/opt/zeek/logs/current/conn.log", help="Zeek conn.log path")
    parser.add_argument("--interval", type=float, default=2.0, help="Seconds between batches")
    parser.add_argument("--threshold", type=float, default=0.95, help="Anomaly threshold")
    parser.add_argument("--from-start", action="store_true", help="Send existing lines first")
    args = parser.parse_args()

    log_path = Path(args.log).expanduser()
    if not log_path.exists():
        raise SystemExit(f"Zeek log not found: {log_path}")

    header = read_header(log_path)
    if not header:
        print("Warning: no Zeek #fields header found. JSON lines still work.")

    handle = log_path.open("r", encoding="utf-8", errors="replace")
    if not args.from_start:
        handle.seek(0, 2)

    print(f"Streaming {log_path} to {args.api} (analysis {args.analysis_id})")
    total = 0
    try:
        while True:
            batch: list[str] = []
            for _ in range(500):
                line = handle.readline()
                if not line:
                    break
                if line.strip() and not line.startswith("#"):
                    batch.append(line.rstrip("\n"))
            if batch:
                try:
                    result = post(args.api, args.analysis_id, header + batch, args.threshold)
                    total += int(result.get("processed", 0))
                    print(
                        f"sent={len(batch)} processed={result.get('processed')} "
                        f"suspicious={result.get('suspicious')} total={total}"
                    )
                except (urllib.error.URLError, TimeoutError) as exc:
                    print(f"send failed, retrying: {exc}")
                    time.sleep(2)
                    continue
            time.sleep(args.interval)
            # Reopen after log rotation.
            try:
                if log_path.stat().st_ino != Path(handle.name).stat().st_ino:
                    handle.close()
                    handle = log_path.open("r", encoding="utf-8", errors="replace")
                    header = read_header(log_path)
            except OSError:
                pass
    except KeyboardInterrupt:
        print(f"Stopped. Total processed records: {total}")
    finally:
        handle.close()


if __name__ == "__main__":
    main()
