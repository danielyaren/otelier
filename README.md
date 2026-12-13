# otelier

An OpenTelemetry sidecar for AI agents. Accepts OTLP/HTTP logs, traces, and metrics, forwards them upstream with optional sampling and secret redaction, wraps CLI commands, and exposes local query interfaces over HTTP and MCP.

## Install

### Build from source

Requires Zig 0.17.1+.

```sh
zig build test
zig build -Doptimize=ReleaseSafe
```

Output binary: `zig-out/bin/otelier`.

Cross-compile for Linux (`x86_64-linux-musl`) and build the container image:

```sh
zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe -p zig-out-linux
docker build -t otelier:latest .
```

## Usage

### Sidecar

Run the OTLP/HTTP sidecar and forward telemetry upstream:

```sh
./zig-out/bin/otelier sidecar \
  --port 4318 \
  --forward https://otlp-gateway.grafana.net/otlp \
  --forward-header "Authorization: Basic $GRAFANA_OTLP_TOKEN" \
  --sample-ok 0.1 \
  --scrub-secrets \
  --max-mb 32 \
  --ttl 1800
```

Custom secret prefixes and rule overrides:

```sh
./zig-out/bin/otelier sidecar \
  --port 4318 \
  --forward https://otlp-gateway.grafana.net/otlp \
  --forward-header "Authorization: Basic $GRAFANA_OTLP_TOKEN" \
  --scrub-secrets \
  --scrub-prefix "xoxb-=[REDACTED_SLACK]" \
  --no-scrub-aws
```

Multi-target routing via a JSON configuration file:

```sh
./zig-out/bin/otelier sidecar --port 4318 --config otelier.example.json
```

Supervise a child process:

```sh
./zig-out/bin/otelier sidecar --port 4318 --forward http://127.0.0.1:4320 -- python3 my_agent.py
```

Configure OpenTelemetry SDKs with `OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318`. Accepts JSON and Protobuf payloads (with optional gzip compression) on `/v1/logs`, `/v1/traces`, and `/v1/metrics`.

### Command wrapper (`exec`)

Run a command and emit a trace span, stdout/stderr logs, and execution metrics while preserving the exit code:

```sh
./zig-out/bin/otelier exec --endpoint http://127.0.0.1:4318 --service ci-agent -- pytest
```

### MCP

Query over HTTP (`POST /mcp`, JSON-RPC 2.0):

```sh
curl -s http://127.0.0.1:4318/mcp \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"otelier_sidecar_status","arguments":{}}}'
```

Or run over stdio against a local data directory:

```sh
./zig-out/bin/otelier mcp --dir ./otelier_data
```

### LLM / MCP proxy

Optional proxy for extracting `gen_ai.*` token usage and detecting repeated tool-call loops:

```sh
./zig-out/bin/otelier sidecar \
  --port 4318 \
  --llm-proxy-port 4319 \
  --llm-upstream https://api.openai.com
```

## MCP Tools

Available via `POST /mcp` and `otelier mcp`:

| Tool | Description |
| :--- | :--- |
| `logz_summarize` | Grouped log pattern summary with counts, severities, and an exemplar per pattern. |
| `logz_diff` | Compare log patterns between baseline and target windows (`NEW`, `SPIKE`, `DROP`, `GONE`). |
| `logz_query` | Query logs with LogQL or LogsQL syntax. |
| `logz_context` | Fetch log lines within a time window around a timestamp. |
| `tracez_search` | Search traces with TraceQL-style filters. |
| `tracez_get` | Fetch a span tree by `trace_id` with correlated logs. |
| `metricz_names` | List metric names and store stats. |
| `metricz_query` | Query metrics with PromQL-style expressions. |
| `otelier_correlate` | Correlate traces and logs around a unix timestamp. |
| `otelier_sidecar_status` | Local store and OTLP forwarder status. |
| `otelier_fleet_anomalies` | List tracked agents with loop or error anomalies. |

## HTTP Endpoints

- `POST /v1/logs`, `POST /v1/traces`, `POST /v1/metrics` — OTLP/HTTP ingest (JSON and Protobuf)
- `POST /mcp` — JSON-RPC 2.0 MCP endpoint
- `GET /api/sidecar/status` — Store and forwarder status
- `GET /api/fleet` — Tracked agents, `gen_ai.*` totals, and anomalies
- `GET /api/correlate?ts=<unix_sec>&window=15&service=<name>` — Cross-signal correlation
- `GET /api/metrics/names`, `GET /api/metrics/stats`, `GET /api/metrics/query?q=...` — Metric queries
- `GET /api/search`, `GET /api/traces/<trace_id>` — Trace queries
- `POST /api/flush`, `POST /api/prune` — Manual flush and retention pruning
- `GET /healthz`, `GET /readyz` — Health checks

## License

Apache License 2.0 — see [LICENSE](LICENSE).
