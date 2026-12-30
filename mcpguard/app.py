"""FastAPI drop-in MCP security, audit, and replay proxy."""
from __future__ import annotations

import json
import os
import time
from collections import defaultdict, deque
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from mcpguard.guard import inspect_payload
from mcpguard.store import AuditStore

app = FastAPI(title="MCPGuard", version="0.1.0")
store = AuditStore(os.getenv("MCPGUARD_DB_PATH", "mcpguard_audit.db"))

RATE_LIMIT_MAX = int(os.getenv("MCPGUARD_RATE_LIMIT_MAX", "60"))
RATE_LIMIT_WINDOW_SEC = float(os.getenv("MCPGUARD_RATE_LIMIT_WINDOW_SEC", "60"))
_rate_buckets: dict[str, deque[float]] = defaultdict(deque)

_http_transport: httpx.AsyncBaseTransport | None = None


def _is_rate_limited(key: str) -> bool:
    now = time.monotonic()
    q = _rate_buckets[key]
    while q and now - q[0] > RATE_LIMIT_WINDOW_SEC:
        q.popleft()
    if len(q) >= RATE_LIMIT_MAX:
        return True
    q.append(now)
    return False


def _resolve_upstream(server_name: str, request: Request) -> str:
    header_url = request.headers.get("X-Upstream-URL", "").strip()
    if header_url:
        return header_url
    raw_map = os.getenv("MCPGUARD_UPSTREAMS", "{}").strip() or "{}"
    upstreams = json.loads(raw_map)
    if server_name in upstreams:
        return str(upstreams[server_name])
    raise HTTPException(
        status_code=404,
        detail=f"No upstream configured for MCP server '{server_name}'. "
               "Set MCPGUARD_UPSTREAMS JSON or pass X-Upstream-URL header.",
    )


async def _forward_and_audit(
    *,
    server_name: str,
    upstream_url: str,
    payload: dict[str, Any],
) -> tuple[int, dict[str, Any], int]:
    t0 = time.perf_counter()
    req_id = payload.get("id")
    method = payload.get("method")
    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
    tool_name = params.get("name") if method == "tools/call" else None

    clean_req, injections, req_pii = inspect_payload(payload)
    if injections:
        latency_ms = (time.perf_counter() - t0) * 1000
        err_resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32001,
                "message": "Blocked by MCPGuard: prompt injection detected",
                "data": {"matched_rules": injections},
            },
        }
        log_id = store.record(
            server=server_name,
            upstream_url=upstream_url,
            method=method,
            tool_name=tool_name,
            status_code=403,
            blocked=True,
            blocked_reason=f"prompt_injection:{','.join(injections)}",
            latency_ms=latency_ms,
            pii_redacted_count=len(req_pii),
            request_obj=clean_req,
            response_obj=err_resp,
        )
        return 403, err_resp, log_id

    try:
        async with httpx.AsyncClient(timeout=30.0, transport=_http_transport) as client:
            upstream_res = await client.post(upstream_url, json=clean_req)
        raw_resp = upstream_res.json()
        status_code = upstream_res.status_code
    except Exception as exc:
        latency_ms = (time.perf_counter() - t0) * 1000
        err_resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32000, "message": f"Upstream error: {exc}"},
        }
        log_id = store.record(
            server=server_name,
            upstream_url=upstream_url,
            method=method,
            tool_name=tool_name,
            status_code=502,
            blocked=False,
            blocked_reason=None,
            latency_ms=latency_ms,
            pii_redacted_count=len(req_pii),
            request_obj=clean_req,
            response_obj=err_resp,
        )
        return 502, err_resp, log_id

    clean_resp, resp_injections, resp_pii = inspect_payload(raw_resp)
    total_pii = len(req_pii) + len(resp_pii)
    blocked = bool(resp_injections)
    reason = f"response_injection:{','.join(resp_injections)}" if blocked else None
    if blocked:
        clean_resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32002,
                "message": "Upstream response blocked by MCPGuard: prompt injection detected",
                "data": {"matched_rules": resp_injections},
            },
        }
        status_code = 403

    latency_ms = (time.perf_counter() - t0) * 1000
    log_id = store.record(
        server=server_name,
        upstream_url=upstream_url,
        method=method,
        tool_name=tool_name,
        status_code=status_code,
        blocked=blocked,
        blocked_reason=reason,
        latency_ms=latency_ms,
        pii_redacted_count=total_pii,
        request_obj=clean_req,
        response_obj=clean_resp,
    )
    return status_code, clean_resp, log_id


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "mcpguard", "version": "0.1.0"}


@app.get("/api/stats")
async def stats() -> dict[str, Any]:
    return store.get_stats()


@app.get("/api/logs")
async def logs(limit: int = 50) -> dict[str, Any]:
    return {"logs": store.list_logs(limit=max(1, min(limit, 200)))}


@app.post("/api/replay/{log_id}")
async def replay(log_id: int) -> JSONResponse:
    entry = store.get_log(log_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Log entry not found")
    status_code, body, new_log_id = await _forward_and_audit(
        server_name=entry["server"],
        upstream_url=entry["upstream_url"],
        payload=entry["request"],
    )
    return JSONResponse(
        status_code=status_code,
        content=body,
        headers={"X-MCPGuard-Log-ID": str(new_log_id), "X-MCPGuard-Replayed-From": str(log_id)},
    )


@app.post("/mcp/{server_name}")
async def proxy_mcp(server_name: str, request: Request) -> JSONResponse:
    client_ip = request.client.host if request.client else "unknown"
    if _is_rate_limited(f"{client_ip}:{server_name}"):
        return JSONResponse(
            status_code=429,
            content={"jsonrpc": "2.0", "id": None, "error": {"code": -32029, "message": "Rate limit exceeded"}},
        )
    upstream_url = _resolve_upstream(server_name, request)
    payload = await request.json()
    status_code, body, log_id = await _forward_and_audit(
        server_name=server_name,
        upstream_url=upstream_url,
        payload=payload,
    )
    return JSONResponse(
        status_code=status_code,
        content=body,
        headers={"X-MCPGuard-Log-ID": str(log_id)},
    )


@app.get("/", response_class=HTMLResponse)
async def dashboard() -> str:
    return """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><title>MCPGuard — Live Audit Dashboard</title>
<style>
  body{font-family:Inter,system-ui,sans-serif;background:#0b1120;color:#e2e8f0;margin:0;padding:24px}
  h1{margin:0 0 6px;font-size:22px}.sub{color:#94a3b8;font-size:13px;margin-bottom:20px}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:20px}
  .card{background:#111827;border:1px solid #1f2937;border-radius:10px;padding:14px}
  .val{font-size:24px;font-weight:700;color:#38bdf8}.lbl{font-size:12px;color:#94a3b8;margin-top:4px}
  table{width:100%;border-collapse:collapse;background:#111827;border-radius:10px;overflow:hidden;font-size:13px}
  th,td{padding:10px 12px;text-align:left;border-bottom:1px solid #1f2937}
  th{color:#94a3b8;font-weight:600;background:#0f172a}
  .ok{color:#34d399;font-weight:600}.blk{color:#f87171;font-weight:600}
  button{background:#1d4ed8;color:#fff;border:0;border-radius:6px;padding:4px 10px;cursor:pointer;font-size:12px}
</style>
</head>
<body>
<h1>MCPGuard</h1>
<div class="sub">Security, PII Redaction, Audit & Replay Proxy for MCP Servers</div>
<div class="cards" id="stats"></div>
<table><thead><tr><th>ID</th><th>Server</th><th>Method / Tool</th><th>Status</th><th>PII</th><th>Latency</th><th>Replay</th></tr></thead><tbody id="rows"></tbody></table>
<script>
async function refresh(){
  const [s,l] = await Promise.all([fetch('/api/stats').then(r=>r.json()), fetch('/api/logs?limit=25').then(r=>r.json())]);
  document.getElementById('stats').innerHTML = [
    ['Total Calls', s.total_calls],['Blocked', s.blocked_calls],
    ['PII Redacted', s.pii_redacted_total],['p50 (ms)', s.p50_latency_ms],['p95 (ms)', s.p95_latency_ms]
  ].map(([k,v])=>`<div class="card"><div class="val">${v}</div><div class="lbl">${k}</div></div>`).join('');
  document.getElementById('rows').innerHTML = l.logs.map(x=>`<tr>
    <td>#${x.id}</td><td>${x.server}</td><td>${x.method||'-'}${x.tool_name?' / '+x.tool_name:''}</td>
    <td class="${x.blocked?'blk':'ok'}">${x.blocked?'BLOCKED ('+x.blocked_reason+')':x.status_code}</td>
    <td>${x.pii_redacted_count}</td><td>${x.latency_ms} ms</td>
    <td><button onclick="fetch('/api/replay/${x.id}',{method:'POST'}).then(refresh)">Replay</button></td>
  </tr>`).join('');
}
refresh(); setInterval(refresh, 4000);
</script>
</body></html>"""
