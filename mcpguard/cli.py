"""Zero-dependency stdio proxy CLI for MCPGuard (Claude Desktop / Cursor / CLI agents).

Usage:
    mcpguard wrap -- npx -y @modelcontextprotocol/server-filesystem .
    python -m mcpguard.cli wrap --server fs --db mcpguard_audit.db -- npx -y ...
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from typing import Any, IO

from mcpguard.guard import inspect_payload
from mcpguard.store import AuditStore


def _write_line(stream: IO[str], line: str, lock: threading.Lock) -> None:
    with lock:
        stream.write(line if line.endswith("\n") else line + "\n")
        stream.flush()


def _extract_meta(payload: dict[str, Any]) -> tuple[Any, str | None, str | None]:
    req_id = payload.get("id")
    method = payload.get("method")
    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
    tool_name = params.get("name") if method == "tools/call" else None
    return req_id, method if isinstance(method, str) else None, tool_name if isinstance(tool_name, str) else None


def _proxy_streams(
    client_in: IO[str],
    client_out: IO[str],
    server_in: IO[str],
    server_out: IO[str],
    *,
    server_name: str,
    upstream_cmd: str,
    store: AuditStore,
) -> None:
    """Bidirectional JSON-RPC 2.0 line proxy with PII redaction & prompt-injection blocking."""
    out_lock = threading.Lock()
    in_lock = threading.Lock()

    def client_to_server() -> None:
        try:
            for raw_line in client_in:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                t0 = time.perf_counter()
                try:
                    payload = json.loads(stripped)
                except json.JSONDecodeError:
                    _write_line(server_in, stripped, in_lock)
                    continue

                if not isinstance(payload, dict):
                    _write_line(server_in, json.dumps(payload), in_lock)
                    continue

                req_id, method, tool_name = _extract_meta(payload)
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
                    store.record(
                        server=server_name,
                        upstream_url=f"stdio://{upstream_cmd}",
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
                    _write_line(client_out, json.dumps(err_resp), out_lock)
                    continue

                if req_pii:
                    latency_ms = (time.perf_counter() - t0) * 1000
                    store.record(
                        server=server_name,
                        upstream_url=f"stdio://{upstream_cmd}",
                        method=method,
                        tool_name=tool_name,
                        status_code=200,
                        blocked=False,
                        blocked_reason=None,
                        latency_ms=latency_ms,
                        pii_redacted_count=len(req_pii),
                        request_obj=clean_req,
                        response_obj={"_mcpguard_note": "request_forwarded_pii_redacted"},
                    )

                _write_line(server_in, json.dumps(clean_req), in_lock)
        finally:
            try:
                server_in.close()
            except OSError:
                pass

    def server_to_client() -> None:
        for raw_line in server_out:
            stripped = raw_line.strip()
            if not stripped:
                continue
            t0 = time.perf_counter()
            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError:
                _write_line(client_out, stripped, out_lock)
                continue

            if not isinstance(payload, dict):
                _write_line(client_out, json.dumps(payload), out_lock)
                continue

            req_id = payload.get("id")
            clean_resp, resp_injections, resp_pii = inspect_payload(payload)
            if resp_injections:
                latency_ms = (time.perf_counter() - t0) * 1000
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32002,
                        "message": "Upstream response blocked by MCPGuard: prompt injection detected",
                        "data": {"matched_rules": resp_injections},
                    },
                }
                store.record(
                    server=server_name,
                    upstream_url=f"stdio://{upstream_cmd}",
                    method="response",
                    tool_name=None,
                    status_code=403,
                    blocked=True,
                    blocked_reason=f"response_injection:{','.join(resp_injections)}",
                    latency_ms=latency_ms,
                    pii_redacted_count=len(resp_pii),
                    request_obj={"id": req_id},
                    response_obj=err_resp,
                )
                _write_line(client_out, json.dumps(err_resp), out_lock)
                continue

            if resp_pii:
                latency_ms = (time.perf_counter() - t0) * 1000
                store.record(
                    server=server_name,
                    upstream_url=f"stdio://{upstream_cmd}",
                    method="response",
                    tool_name=None,
                    status_code=200,
                    blocked=False,
                    blocked_reason=None,
                    latency_ms=latency_ms,
                    pii_redacted_count=len(resp_pii),
                    request_obj={"id": req_id},
                    response_obj=clean_resp,
                )

            _write_line(client_out, json.dumps(clean_resp), out_lock)

    t_c2s = threading.Thread(target=client_to_server, daemon=True)
    t_s2c = threading.Thread(target=server_to_client, daemon=True)
    t_c2s.start()
    t_s2c.start()
    t_c2s.join()
    t_s2c.join()


def cmd_wrap(command: list[str], *, server_name: str, db_path: str) -> int:
    if not command:
        print("mcpguard wrap: missing command after '--'", file=sys.stderr)
        return 2

    store = AuditStore(db_path)
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        _proxy_streams(
            sys.stdin,
            sys.stdout,
            proc.stdout,
            proc.stdin,
            server_name=server_name,
            upstream_cmd=" ".join(command),
            store=store,
        )
    except KeyboardInterrupt:
        proc.terminate()
    finally:
        return proc.wait()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mcpguard", description="MCPGuard security & audit proxy CLI")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    wrap = sub.add_parser("wrap", help="Wrap any stdio MCP server with MCPGuard protection")
    wrap.add_argument("--server", default="stdio-server", help="Friendly server label for audit logs")
    wrap.add_argument(
        "--db",
        default=os.getenv("MCPGUARD_DB_PATH", "mcpguard_audit.db"),
        help="Path to SQLite audit database",
    )
    wrap.add_argument("command", nargs=argparse.REMAINDER, help="Target command after '--'")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.subcommand == "wrap":
        cmd = list(args.command)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        return cmd_wrap(cmd, server_name=args.server, db_path=args.db)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
