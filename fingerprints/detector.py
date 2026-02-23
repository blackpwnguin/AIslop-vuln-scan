from __future__ import annotations

import asyncio
import json
import re
from typing import Optional, Tuple

import aiohttp

from scanner.types import ProbeResult

TITLE_RE = re.compile(r"<title>(.*?)</title>", re.IGNORECASE | re.DOTALL)


async def classify(session: aiohttp.ClientSession, probe: ProbeResult) -> Tuple[str, Optional[str]]:
    """Return (service, evidence) for a probe result."""
    if not probe.ok:
        return "unreachable", probe.error

    ollama = await detect_ollama(session, probe)
    if ollama:
        return ollama

    openclaw = await detect_openclaw(session, probe)
    if openclaw:
        return openclaw

    generic = detect_generic_agent(probe)
    if generic:
        return generic

    return "unknown", None


async def detect_ollama(session: aiohttp.ClientSession, probe: ProbeResult) -> Optional[Tuple[str, str]]:
    if probe.target.port != 11434:
        return None

    url = f"http://{probe.target.host}:{probe.target.port}/api/tags"
    try:
        async with session.get(url, allow_redirects=True) as resp:
            if resp.status != 200:
                return None
            payload = await resp.json(content_type=None)
            if isinstance(payload, dict) and "models" in payload:
                return "ollama", "GET /api/tags returned model list"
    except Exception:
        return None
    return None


async def detect_openclaw(session: aiohttp.ClientSession, probe: ProbeResult) -> Optional[Tuple[str, str]]:
    if probe.target.port != 18789:
        return None

    ws_url = f"ws://{probe.target.host}:{probe.target.port}/"
    try:
        async with session.ws_connect(ws_url, timeout=2) as ws:
            try:
                msg = await ws.receive(timeout=2)
            except asyncio.TimeoutError:
                return None
            if msg.type == aiohttp.WSMsgType.TEXT:
                text = msg.data
                if "A2UI" in text or "gateway" in text:
                    return "openclaw", "WebSocket handshake exposed A2UI gateway schema"
    except Exception:
        return None
    return None


def detect_generic_agent(probe: ProbeResult) -> Optional[Tuple[str, str]]:
    headers = {k.lower(): v for k, v in probe.headers.items()}
    server_header = headers.get("server", "").lower()
    if any(keyword in server_header for keyword in ("agent", "chatbot", "model")):
        return "agent", f"Server header matched: {headers.get('server')}"

    snippet = probe.body_snippet or ""
    title_match = TITLE_RE.search(snippet)
    if title_match:
        title = title_match.group(1).strip().lower()
        if any(keyword in title for keyword in ("agent", "chatbot", "model server")):
            return "agent", f"HTML title suggests agent: {title_match.group(1).strip()}"
    return None
