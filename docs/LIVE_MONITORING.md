# Live monitoring with Zeek

NetSentry AI can score network flows continuously. The recommended capture tool
is **Zeek**: free, open source, low overhead, and it writes structured
connection logs.

**CICFlowMeter** is the alternative. It is also free, but it is a Java desktop
tool and its feature set is larger than the model schema. Zeek is easier to run
on a server, and its `conn.log` is simple to tail. Use CICFlowMeter only if your
supervisor requires its exact flow features.

## How the pipeline works

```
authorised test network
        │  packet capture (Zeek)
        ▼
Zeek conn.log (TSV or JSON lines)
        │  tail + parse
        ▼
canonical 19-feature row (missing values imputed)
        │
        ▼
saved preprocessor → supervised model + Isolation Forest
        │
        ▼
flow score, anomaly percentile, category, priority
        │
        ├── Live Monitoring page (polling every 2 s)
        └── live_events table + investigation alerts
```

The monitor reuses the exact preprocessor and models from a completed analysis.
Feature alignment is therefore identical to offline training.

## 1. Install Zeek on the capture host

Ubuntu / Debian (official package repository):

```bash
sudo apt-get install zeek
```

Docker (no host install):

```bash
docker run --rm -it --net=host zeek/zeek zeek -i eth0
```

Windows: use WSL2 or capture on a Linux host.

## 2. Capture on an authorised network

Only capture traffic on a test network that you own or have written permission
to monitor.

```bash
sudo zeek -i eth0
ls -l conn.log
```

For a live-updating file:

```bash
tail -F conn.log
```

Zeek writes `conn.log` in the working directory, or under
`/opt/zeek/logs/current/conn.log` when installed from the package.

## 3. Send the real log to NetSentry AI

Run an analysis first. The live monitor needs a saved model bundle.

### Option A: upload the log (works on Render)

1. Open **Live Monitoring**.
2. Set the anomaly threshold.
3. Press **Score uploaded log** and choose the `conn.log`.

The API request:

```bash
curl -X POST https://netsentry-api-xs0x.onrender.com/api/live/ingest \
  -F "file=@conn.log" \
  -F "analysis_id=1" \
  -F "anomaly_threshold=0.95"
```

### Option B: tail the log on a local server

1. Enter the path, for example `/opt/zeek/logs/current/conn.log`.
2. Set the interval and threshold, then press **Start monitoring**.

```bash
curl -X POST http://localhost:8000/api/live/start \
  -H "Content-Type: application/json" \
  -d '{"mode":"zeek","path":"/opt/zeek/logs/current/conn.log","interval_ms":500,"anomaly_threshold":0.95}'
```

### Option C: stream from the capture host

Use the agent on the machine that runs Zeek. It tails the log and posts new
lines every few seconds. This gives continuous real live scoring on Render.

```bash
python scripts/zeek_agent.py \
  --api https://netsentry-api-xs0x.onrender.com \
  --analysis-id 1 \
  --log /opt/zeek/logs/current/conn.log
```

Add `--from-start` to send the existing lines first.

Stop a server-side tail with `POST /api/live/stop`. Read the last events with
`GET /api/live/events`. Stored events are available at `GET /api/live/history`.

## 4. Feature mapping

| Zeek field | Canonical feature |
|---|---|
| `duration` | `duration` |
| `orig_pkts`, `resp_pkts` | `src_pkts`, `dst_pkts` |
| `orig_bytes`, `resp_bytes` | `src_bytes`, `dst_bytes` |
| bytes / duration | `rate`, `src_load`, `dst_load` |
| `proto` | `protocol` |
| `service` | `service` |
| `conn_state` | `state` |
| `id.orig_h`, `id.resp_h` | `src_ip`, `dst_ip` |
| not in conn.log | TTL, jitter, counts (left missing) |

Zeek does not provide every training feature. Those fields stay missing and the
saved imputer fills them. The parser does not write default TTL, jitter or
count values. This is documented as a limitation: live scores are less precise
than offline scores on a full dataset.

## 5. Safety and scope

- Only monitor networks you are authorised to test.
- Live alerts are investigation leads, not proof of an attack.
- Keep one backend worker while live monitoring runs (the monitor state is in
  process memory).
- Test with a short real `conn.log` capture before a long run.
