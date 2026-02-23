from __future__ import annotations

from typing import List

from data.db import Database
from notifier.contact import lookup_contacts
from notifier.template import build_disclosure_email


async def generate_notifications(
    db: Database, contact_email: str = "your-email@domain.com", research_id: str = "001"
) -> List[str]:
    """Fetch pending findings, enrich with WHOIS contacts, and render disclosure emails."""
    await db.initialize()
    pending = await db.fetch_pending()

    messages: list[str] = []
    for finding in pending:
        contacts = await lookup_contacts(finding.ip)
        messages.append(build_disclosure_email(finding, contacts, contact_email, research_id))
        await db.mark_notified(finding.ip, finding.port, finding.service)

    await db.close()
    return messages
