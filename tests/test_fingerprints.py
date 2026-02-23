import asyncio
import unittest

import aiohttp

from fingerprints.detector import classify, detect_generic_agent
from scanner.types import ProbeResult, ProbeTarget


class FakeResponse:
    def __init__(self, status: int = 200, json_payload=None):
        self.status = status
        self._json = json_payload or {}

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def json(self, content_type=None):
        return self._json


class FakeWSMessage:
    def __init__(self, data: str):
        self.type = aiohttp.WSMsgType.TEXT
        self.data = data


class FakeWSConnection:
    def __init__(self, message: FakeWSMessage):
        self._message = message

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def receive(self, timeout: float = 2.0):
        await asyncio.sleep(0)
        return self._message


class FakeSession:
    def __init__(self, responses=None, ws_connections=None):
        self.responses = responses or {}
        self.ws_connections = ws_connections or {}

    def get(self, url: str, allow_redirects: bool = True):
        return self.responses[url]

    def ws_connect(self, url: str, timeout: float = 2.0):
        return self.ws_connections[url]


class FingerprintTests(unittest.IsolatedAsyncioTestCase):
    async def test_classify_returns_unreachable_on_error(self):
        probe = ProbeResult(target=ProbeTarget("1.2.3.4", 1234), status=None, headers={}, body_snippet=None, error="boom")
        service, evidence = await classify(FakeSession(), probe)
        self.assertEqual(service, "unreachable")
        self.assertEqual(evidence, "boom")

    async def test_detects_ollama_via_tags_endpoint(self):
        host = "203.0.113.10"
        probe = ProbeResult(target=ProbeTarget(host, 11434), status=200, headers={}, body_snippet="")
        url = f"http://{host}:11434/api/tags"
        session = FakeSession(responses={url: FakeResponse(json_payload={"models": [{"name": "foo"}]})})

        service, evidence = await classify(session, probe)

        self.assertEqual(service, "ollama")
        self.assertIn("/api/tags", evidence)

    async def test_detects_openclaw_over_websocket(self):
        host = "198.51.100.8"
        probe = ProbeResult(target=ProbeTarget(host, 18789), status=200, headers={}, body_snippet="")
        ws_url = f"ws://{host}:18789/"
        ws_message = FakeWSMessage("A2UI gateway ready")
        session = FakeSession(ws_connections={ws_url: FakeWSConnection(ws_message)})

        service, evidence = await classify(session, probe)

        self.assertEqual(service, "openclaw")
        self.assertIn("A2UI", evidence)

    def test_generic_agent_detection_from_headers(self):
        probe = ProbeResult(
            target=ProbeTarget("agent.local", 8080),
            status=200,
            headers={"Server": "MyAgentServer/1.0"},
            body_snippet=None,
        )

        result = detect_generic_agent(probe)

        self.assertEqual(result, ("agent", "Server header matched: MyAgentServer/1.0"))

    def test_generic_agent_detection_from_title(self):
        html = "<html><head><title>Local Chatbot Console</title></head><body></body></html>"
        probe = ProbeResult(
            target=ProbeTarget("agent.local", 8080),
            status=200,
            headers={},
            body_snippet=html,
        )

        result = detect_generic_agent(probe)

        self.assertEqual(result, ("agent", "HTML title suggests agent: Local Chatbot Console"))


if __name__ == "__main__":
    unittest.main()
