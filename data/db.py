from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import aiosqlite

from scanner.types import ProbeResult


@dataclass
class Finding:
    ip: str
    port: int
    service: str
    date_found: datetime
    notification_status: str = "pending"
    details: Optional[str] = None


class Database:
    """Async SQLite helper for storing discovery results."""

    def __init__(self, path: str):
        self.path = Path(path)
        self._conn: Optional[aiosqlite.Connection] = None

    async def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self.path.as_posix())
        await self._conn.execute("PRAGMA journal_mode=WAL;")
        await self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                service TEXT NOT NULL,
                date_found TEXT NOT NULL,
                notification_status TEXT NOT NULL DEFAULT 'pending',
                details TEXT,
                UNIQUE(ip, port, service)
            );
            """
        )
        await self._conn.commit()

    async def record_probe(
        self, probe: ProbeResult, service: str = "unknown", evidence: Optional[str] = None
    ) -> bool:
        if self._conn is None:
            raise RuntimeError("Database not initialized")
        if not probe.ok:
            return False

        now = datetime.now(timezone.utc).isoformat()
        details = json.dumps(
            {
                "status": probe.status,
                "headers": probe.headers,
                "body_snippet": (probe.body_snippet or "")[:512],
                "evidence": evidence,
            }
        )
        await self._conn.execute(
            """
            INSERT OR IGNORE INTO findings (ip, port, service, date_found, notification_status, details)
            VALUES (?, ?, ?, ?, 'pending', ?);
            """,
            (probe.target.host, probe.target.port, service, now, details),
        )
        await self._conn.commit()
        return True

    async def fetch_pending(self) -> list[Finding]:
        if self._conn is None:
            raise RuntimeError("Database not initialized")

        cursor = await self._conn.execute(
            """
            SELECT ip, port, service, date_found, notification_status, details
            FROM findings
            WHERE notification_status = 'pending'
            ORDER BY date_found DESC;
            """
        )
        rows = await cursor.fetchall()
        await cursor.close()

        pending: list[Finding] = []
        for ip, port, service, date_found, status, details in rows:
            pending.append(
                Finding(
                    ip=ip,
                    port=port,
                    service=service,
                    date_found=datetime.fromisoformat(date_found),
                    notification_status=status,
                    details=details,
                )
            )
        return pending

    async def mark_notified(self, ip: str, port: int, service: str) -> None:
        if self._conn is None:
            raise RuntimeError("Database not initialized")

        await self._conn.execute(
            """
            UPDATE findings
            SET notification_status = 'notified'
            WHERE ip = ? AND port = ? AND service = ?;
            """,
            (ip, port, service),
        )
        await self._conn.commit()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None
