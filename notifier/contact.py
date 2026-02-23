from __future__ import annotations
import asyncio
from typing import List
from ipwhois import IPWhois

async def lookup_contacts(ip: str) -> List[str]:
    """Run an RDAP lookup in a thread to find technical contacts for disclosure."""
    loop = asyncio.get_running_loop()

    def _lookup() -> List[str]:
        emails: set[str] = set()
        try:
            # RDAP is preferred over WHOIS for automated scientific research
            obj = IPWhois(ip)
            # depth=1 focuses on the most specific network assignment
            result = obj.lookup_rdap(depth=1)
            
            # Navigate the JSON structure to find technical contacts
            for entity_name, entity_data in result.get("entities", {}).items():
                vcard = entity_data.get("vcardArray", [])
                if len(vcard) > 1:
                    for entry in vcard[1]:
                        if entry[0] == 'email':
                            emails.add(entry[3])
            
            return sorted(emails)
        except Exception:
            return []

    try:
        # Standardize on 120-second timeout to handle slow registry responses
        return await asyncio.wait_for(loop.run_in_executor(None, _lookup), timeout=120)
    except (asyncio.TimeoutError, Exception):
        return []