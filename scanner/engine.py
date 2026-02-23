from __future__ import annotations

import asyncio
from typing import Iterable, List, Sequence

import aiohttp

from config import ScanConfig
from data.db import Database
from fingerprints.detector import classify
from scanner.types import ProbeResult, ProbeTarget


class ScannerEngine:
    """Asynchronous service checker that grabs headers without executing remote code."""

    def __init__(self, config: ScanConfig, db: Database):
        if config.allow_exploit:
            raise ValueError("Exploit actions are disabled by policy.")
        self.config = config
        self.db = db
        self._semaphore = asyncio.Semaphore(config.connection_limit)
        self._timeout = aiohttp.ClientTimeout(total=config.timeout)

    async def _probe(self, session: aiohttp.ClientSession, target: ProbeTarget) -> ProbeResult:
        url = f"http://{target.host}:{target.port}/"
        try:
            async with session.get(url, allow_redirects=True) as resp:
                body = await resp.content.read(2048)
                snippet = body.decode(errors="ignore")
                return ProbeResult(
                    target=target,
                    status=resp.status,
                    headers={k: v for k, v in resp.headers.items()},
                    body_snippet=snippet,
                )
        except Exception as exc:  # broad catch to keep the scanner running
            return ProbeResult(target=target, status=None, headers={}, body_snippet=None, error=str(exc))

    async def _bounded_probe(self, session: aiohttp.ClientSession, target: ProbeTarget) -> ProbeResult:
        async with self._semaphore:
            probe = await self._probe(session, target)
            service, evidence = await classify(session, probe)
            if probe.ok:
                await self.db.record_probe(probe, service=service, evidence=evidence)
            return probe

    async def scan(self, hosts: Sequence[str]) -> List[ProbeResult]:
        if not hosts:
            return []

        await self.db.initialize()
        connector = aiohttp.TCPConnector(limit=self.config.connection_limit, ssl=self.config.verify_ssl)
        async with aiohttp.ClientSession(
            connector=connector, timeout=self._timeout, headers=self.config.headers()
        ) as session:
            tasks = [
                asyncio.create_task(self._bounded_probe(session, ProbeTarget(host, port)))
                for host in hosts
                for port in self.config.ports
            ]
            results = await asyncio.gather(*tasks)

        await self.db.close()
        return results
