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

## 3. Start monitoring in NetSentry AI

1. Run an analysis first. The live monitor needs a saved model bundle.
2. Open **Live Monitoring**.
3. Choose **Zeek conn.log file**.
4. Enter the path, for example `/opt/zeek/logs/current/conn.log`.
5. Set the interval and anomaly threshold, then press **Start monitoring**.

The same thing through the API:

```bash
curl -X POST http://localhost:8000/api/live/start \
  -H "Content-Type: application/json" \
  -d '{"mode":"zeek","path":"/opt/zeek/logs/current/conn.log","interval_ms":500,"anomaly_threshold":0.95}'
```

Stop with `POST /api/live/stop`. Read the last events with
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
| not in conn.log | TTL, jitter, counts (imputed or defaulted) |

Zeek does not provide every training feature. The saved imputer fills the gaps.
This is documented as a limitation: live scores are less precise than offline
scores on a full dataset.

## 5. Simulator mode

Without root access, choose **Simulator (demo)**. It generates realistic normal
and attack flows in process and pushes them through the same parser, model and
alert logic. Use it for the demonstration; use Zeek for the live-capture
evidence in the report.

## 6. Safety and scope

- Only monitor networks you are authorised to test.
- Live alerts are investigation leads, not proof of an attack.
- Keep one backend worker while live monitoring runs (the monitor state is in
  process memory).
- Test the deployment with the simulator before connecting a real interface.
