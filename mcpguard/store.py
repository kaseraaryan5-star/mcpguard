"""Zero-dependency SQLite audit log store for MCPGuard."""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any


class AuditStore:
    def __init__(self, db_path: str = "mcpguard_audit.db") -> None:
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    server TEXT NOT NULL,
                    upstream_url TEXT NOT NULL,
                    method TEXT,
                    tool_name TEXT,
                    status_code INTEGER NOT NULL,
                    blocked INTEGER NOT NULL,
                    blocked_reason TEXT,
                    latency_ms REAL NOT NULL,
                    pii_redacted_count INTEGER NOT NULL,
                    request_json TEXT NOT NULL,
                    response_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def record(
        self,
        *,
        server: str,
        upstream_url: str,
        method: str | None,
        tool_name: str | None,
        status_code: int,
        blocked: bool,
        blocked_reason: str | None,
        latency_ms: float,
        pii_redacted_count: int,
        request_obj: Any,
        response_obj: Any,
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO logs (
                    ts, server, upstream_url, method, tool_name,
                    status_code, blocked, blocked_reason, latency_ms,
                    pii_redacted_count, request_json, response_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    server,
                    upstream_url,
                    method,
                    tool_name,
                    status_code,
                    int(blocked),
                    blocked_reason,
                    round(latency_ms, 3),
                    pii_redacted_count,
                    json.dumps(request_obj),
                    json.dumps(response_obj),
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def list_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_log(self, log_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM logs WHERE id = ?", (log_id,)).fetchone()
        return self._row_to_dict(row) if row else None

    def get_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_calls,
                    COALESCE(SUM(blocked), 0) AS blocked_calls,
                    COALESCE(SUM(pii_redacted_count), 0) AS pii_redacted_total
                FROM logs
                """
            ).fetchone()
            lat_rows = conn.execute(
                "SELECT latency_ms FROM logs ORDER BY latency_ms ASC"
            ).fetchall()
        lats = [float(r["latency_ms"]) for r in lat_rows]
        p50 = lats[len(lats) // 2] if lats else 0.0
        p95 = lats[min(len(lats) - 1, int(0.95 * len(lats)))] if lats else 0.0
        return {
            "total_calls": int(row["total_calls"]),
            "blocked_calls": int(row["blocked_calls"]),
            "pii_redacted_total": int(row["pii_redacted_total"]),
            "p50_latency_ms": round(p50, 3),
            "p95_latency_ms": round(p95, 3),
        }

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "ts": row["ts"],
            "server": row["server"],
            "upstream_url": row["upstream_url"],
            "method": row["method"],
            "tool_name": row["tool_name"],
            "status_code": row["status_code"],
            "blocked": bool(row["blocked"]),
            "blocked_reason": row["blocked_reason"],
            "latency_ms": row["latency_ms"],
            "pii_redacted_count": row["pii_redacted_count"],
            "request": json.loads(row["request_json"]),
            "response": json.loads(row["response_json"]),
        }
