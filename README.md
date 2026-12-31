# MCPGuard

**Sub-millisecond Security, PII Redaction, Audit & Replay Proxy for HTTP and `stdio` MCP Servers.**

Drop `MCPGuard` in front of any **HTTP/JSON-RPC 2.0** or **`stdio`** Model Context Protocol (MCP) server with a 1-line URL or command wrap — no changes to your agent or tool code required.

## Benchmark (Guardrail Overhead)

Recursive JSON scanning (PII/secret redaction + prompt-injection detection) across 5,000 runs:

| Check | Runs | p50 (ms) | p95 (ms) |
| :--- | ---: | ---: | ---: |
| `inspect_payload` (nested JSON-RPC `tools/call`) | 5,000 | **0.0144** | **0.0616** |

## Architecture

```mermaid
flowchart LR
  A[Claude Desktop / Cursor / Agent] --> B[MCPGuard Proxy<br/>HTTP /mcp/:server or stdio wrap]
  B --> C{Pre-Flight Firewall<br/>Injection + PII Redact + Rate Limit}
  C -- Blocked --> D[403 JSON-RPC -32001]
  C -- Clean --> E[Upstream MCP Server]
  E --> F{Post-Flight Redact<br/>Response PII + Injection}
  F --> G[(SQLite Audit Log)]
  F --> A
```

## Features (v0.2.0)

- **`stdio` Proxy CLI (`mcpguard wrap`):** Zero-extra-dependency wrapper for Claude Desktop, Cursor, and CLI agents — intercepts newline-delimited JSON-RPC 2.0 over `stdin`/`stdout`.
- **Drop-in HTTP JSON-RPC 2.0 Proxy (`POST /mcp/{server_name}`):** Configure via `MCPGUARD_UPSTREAMS` JSON env var or `X-Upstream-URL` header.
- **Bidirectional PII & Injection Firewall (`mcpguard/guard.py`):** Recursively scans nested JSON request & response payloads — redacts API keys (`sk-`, `ghp_`, `AKIA`), JWTs, Slack tokens (`xoxb-` etc.), OpenSSH/RSA/EC/DSA private keys (including truncated blocks without footers), emails, Indian phone numbers (`(?<!\d)` guarded), and PAN cards. Blocks direct and zero-width Unicode/whitespace-obfuscated prompt-injection payloads (`-32001` request, `-32002` response).
- **Sliding-Window Rate Limiting:** Per-client, per-server `429` protection (`MCPGUARD_RATE_LIMIT_MAX` / `MCPGUARD_RATE_LIMIT_WINDOW_SEC`).
- **SQLite Audit Log & 1-Click Replay:** Logs every call (`method`, `tool_name`, `status`, `blocked_reason`, `pii_redacted_count`, `latency_ms`) and replays any HTTP call via `POST /api/replay/{log_id}` or the built-in dashboard.
- **Live Audit Dashboard (`GET /`):** Zero-dependency auto-refreshing UI with `Total Calls`, `Blocked`, `PII Redacted`, `p50/p95 ms`, and 1-click Replay.

## 30-Second Quickstart

### 1. Install (for `mcpguard` CLI + HTTP server)

```bash
python -m pip install -e .
```

### 2. `stdio` Proxy (Claude Desktop / Cursor)

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "mcpguard",
      "args": ["wrap", "--server", "fs", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

### 3. HTTP Proxy (Local)

```bash
export MCPGUARD_UPSTREAMS='{"ask-the-repo":"http://127.0.0.1:8000/mcp"}'
uvicorn mcpguard.app:app --port 8080
```

Open **`http://127.0.0.1:8080`** for the live dashboard.

### Docker

```bash
docker build -t mcpguard .
docker run -p 8080:8080 \
  -e MCPGUARD_UPSTREAMS='{"ask-the-repo":"http://host.docker.internal:8000/mcp"}' \
  mcpguard
```

### Example Proxied Call

```bash
curl -X POST http://127.0.0.1:8080/mcp/ask-the-repo \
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
python -m pytest -v
# 26 passed
```

Covers bidirectional PII & secret redaction (API keys, JWT, Slack, OpenSSH/RSA PEM including truncated keys, Indian phone & PAN), zero-width Unicode & whitespace-obfuscated prompt injection blocking, upstream response injection blocking (`-32002`), false-positive guards, replay, `404`/`502`/`429` paths, dashboard rendering, and 3 real subprocess `stdio` wrap CLI tests.

## Known Limitations (v0.2)

- Rule-based prompt-injection detection catches direct and zero-width/whitespace-obfuscated override phrases; paraphrased semantic attacks need an optional secondary classifier.
- Single-node SQLite storage (swap to PostgreSQL for multi-instance production).
- No auth/RBAC on dashboard endpoints yet — keep behind a private network or reverse proxy.

## Roadmap

- Per-tool allow/deny policies (`mcpguard.yaml`)
- Slack/webhook alerts on blocked calls or secret leaks
- PostgreSQL backend + team auth & API keys

## Author

**Aryan Kasera** · [GitHub](https://github.com/kaseraaryan5-star) · [LinkedIn](https://linkedin.com/in/aryan-kasera-ai) · [Portfolio](https://aryan-kasera-ai.netlify.app)
