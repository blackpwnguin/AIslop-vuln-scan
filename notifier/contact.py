from __future__ import annotations

import asyncio
from typing import List

from ipwhois import IPWhois


async def lookup_contacts(ip: str) -> List[str]:
    """Run a WHOIS lookup in a thread to avoid blocking the event loop."""
    loop = asyncio.get_running_loop()

    def _lookup() -> List[str]:
        emails: set[str] = set()
        obj = IPWhois(ip)
        result = obj.lookup_whois(get_referral=True)
        for net in result.get("nets", []) or []:
            for email in net.get("emails", []) or []:
                emails.add(email)
        return sorted(emails)

    try:
        return await loop.run_in_executor(None, _lookup)
    except Exception:
        return []
