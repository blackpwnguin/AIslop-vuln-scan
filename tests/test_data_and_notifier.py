import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from data.db import Database
from scanner.types import ProbeResult, ProbeTarget


class DatabaseAndNotifierTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "aegis_agent.db"
        self.db = Database(self.db_path.as_posix())

    async def asyncTearDown(self):
        await self.db.close()
        self.tmpdir.cleanup()

    async def test_record_probe_and_fetch_pending(self):
        await self.db.initialize()
        probe = ProbeResult(
            target=ProbeTarget("127.0.0.1", 8080),
            status=200,
            headers={"Server": "Agent/1.0"},
            body_snippet="hello",
        )

        saved = await self.db.record_probe(probe, service="agent", evidence="Server header matched: Agent/1.0")
        self.assertTrue(saved)

        pending = await self.db.fetch_pending()
        self.assertEqual(len(pending), 1)
        finding = pending[0]
        self.assertEqual(finding.ip, "127.0.0.1")
        self.assertEqual(finding.service, "agent")
        self.assertEqual(finding.notification_status, "pending")

        details = json.loads(finding.details)
        self.assertEqual(details["evidence"], "Server header matched: Agent/1.0")
        self.assertEqual(details["status"], 200)

    async def test_generate_notifications_marks_records_as_notified(self):
        await self.db.initialize()
        probe = ProbeResult(
            target=ProbeTarget("203.0.113.77", 11434),
            status=200,
            headers={},
            body_snippet="",
        )
        await self.db.record_probe(probe, service="ollama", evidence="GET /api/tags returned model list")

        with mock.patch("notifier.contact.lookup_contacts", new=mock.AsyncMock(return_value=["owner@example.com"])), \
            mock.patch("notifier.template.build_disclosure_email", return_value="EMAIL BODY") as build_email:
            from notifier.runner import generate_notifications

            messages = await generate_notifications(self.db, contact_email="me@example.com", research_id="42")

        self.assertEqual(messages, ["EMAIL BODY"])
        build_email.assert_called_once()

        await self.db.initialize()
        remaining = await self.db.fetch_pending()
        self.assertEqual(remaining, [])


if __name__ == "__main__":
    unittest.main()
