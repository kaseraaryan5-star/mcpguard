# MCPGuard

**Sub-millisecond Security, PII Redaction, Audit & Replay Proxy for MCP Servers.**

Drop `MCPGuard` in front of any HTTP/JSON-RPC 2.0 Model Context Protocol (MCP) server with a 1-line URL swap — no changes to your agent or tool code required.

## Benchmark (Guardrail Overhead)

Recursive JSON scanning (PII/secret redaction + prompt-injection detection) across 1,000 runs on Apple Silicon:

| Check | Runs | p50 (ms) | p95 (ms) |
| :--- | ---: | ---: | ---: |
| `inspect_payload` (nested JSON-RPC `tools/call`) | 1,000 | **0.0089** | **0.0448** |

Less than **45 microseconds at p95** — practically zero latency overhead.

## Architecture

```mermaid
flowchart LR
  A[Claude Code / Cursor / Agent] --> B[MCPGuard Proxy<br/>POST /mcp/:server]
  B --> C{Pre-Flight Firewall<br/>Injection + PII Redact + Rate Limit}
  C -- Blocked --> D[403 JSON-RPC -32001]
  C -- Clean --> E[Upstream MCP Server]
  E --> F{Post-Flight Redact<br/>Response PII + Injection}
  F --> G[(SQLite Audit Log)]
  F --> A
```

## Features (v0.1.0)

- **Drop-in JSON-RPC 2.0 Proxy (`POST /mcp/{server_name}`):** Configure via `MCPGUARD_UPSTREAMS` JSON env var or `X-Upstream-URL` header.
- **Bidirectional PII & Injection Firewall (`mcpguard/guard.py`):** Recursively scans nested JSON request & response payloads — redacts API keys (`sk-`, `ghp_`, `AKIA`), emails, Indian phone numbers, and PAN cards, and blocks direct prompt-injection phrases before hitting upstream tools.
- **Sliding-Window Rate Limiting:** Per-client, per-server `429` protection (`MCPGUARD_RATE_LIMIT_MAX` / `MCPGUARD_RATE_LIMIT_WINDOW_SEC`).
- **SQLite Audit Log & 1-Click Replay:** Logs every call (`method`, `tool_name`, `status`, `blocked_reason`, `pii_redacted_count`, `latency_ms`) and replays any call via `POST /api/replay/{log_id}` or the built-in dashboard.
- **Live Audit Dashboard (`GET /`):** Zero-dependency auto-refreshing UI with `Total Calls`, `Blocked`, `PII Redacted`, `p50/p95 ms`, and 1-click Replay.

## 30-Second Quickstart

### Local

```bash
pip install -r requirements.txt
export MCPGUARD_UPSTREAMS='{"ask-the-repo":"[http://127.0.0.1:8000/mcp](http://127.0.0.1:8000/mcp)"}'
uvicorn mcpguard.app:app --port 8080
```

Open **`http://127.0.0.1:8080`** for the live dashboard.

### Docker

```bash
docker build -t mcpguard .
docker run -p 8080:8080 \
  -e MCPGUARD_UPSTREAMS='{"ask-the-repo":"[http://host.docker.internal:8000/mcp](http://host.docker.internal:8000/mcp)"}' \
  mcpguard
```

### Example Proxied Call

```bash
curl -X POST [http://127.0.0.1:8080/mcp/ask-the-repo](http://127.0.0.1:8080/mcp/ask-the-repo) \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {"name": "search", "query": "How does auth work?", "api_key": "sk-1234567890abcdef1234"}
  }'
```

## API Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/` | Live Audit Dashboard |
| `GET` | `/health` | Health check |
| `GET` | `/api/stats` | Total calls, blocked count, PII redacted, `p50`/`p95` latency |
| `GET` | `/api/logs` | Recent audit log entries (`?limit=50`) |
| `POST` | `/api/replay/{log_id}` | Replay a logged JSON-RPC call against its upstream |
| `POST` | `/mcp/{server_name}` | Drop-in guarded JSON-RPC 2.0 proxy |

## Testing

```bash
python -m pytest -q
# 5 passed in 0.44s
```

Covers bidirectional PII redaction, pre-flight prompt-injection blocking, 1-click replay, per-client `429` rate limiting, and dashboard rendering using offline `httpx.MockTransport`.

## Known Limitations (v0.1)

- Rule-based prompt-injection detection catches direct override phrases only; paraphrased/obfuscated attacks need an optional secondary classifier.
- Supports HTTP JSON-RPC 2.0 MCP transport (`stdio` wrapper planned next).
- Single-node SQLite storage (swap to PostgreSQL for multi-instance production).
- No auth/RBAC on dashboard endpoints yet — keep behind a private network or reverse proxy.

## Roadmap

- `stdio` proxy CLI (`mcpguard wrap -- npx ...`) for Claude Desktop / Cursor configs
- Per-tool allow/deny policies (`mcpguard.yaml`)
- Slack/webhook alerts on blocked calls or secret leaks
- PostgreSQL backend + team auth & API keys

## Author

**Aryan Kasera** · [GitHub](https://github.com/kaseraaryan5-star) · [LinkedIn](https://linkedin.com/in/aryan-kasera-ai) · [Portfolio](https://aryan-kasera-ai.netlify.app)