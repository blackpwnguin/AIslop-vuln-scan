import asyncio
from typing import List
from .contact import lookup_contacts
from .template import RESEARCH_NOTICE

async def generate_notifications(db, contact_email: str, research_id: str) -> List[str]:
    """
    Step 4: The Disclosure Engine.
    Processes pending findings, resolves owners, and generates alerts.
    """
    # 1. Fetch findings from DB that haven't been notified yet
    # Assumes your Database class has a get_pending method
    pending_findings = db.get_pending_findings()
    
    if not pending_findings:
        return []

    notifications = []

    for finding in pending_findings:
        # Step 3: Resolve owner technical contacts
        contacts = await lookup_contacts(finding['ip'])
        
        if contacts:
            # Step 4: Format the standardized research notice
            # Focus on the 0.0.0.0 bind risk and remediation
            message = RESEARCH_NOTICE.format(
                ip=finding['ip'],
                port=finding['port'],
                agent_type=finding.get('agent_type', 'Unknown AI Agent'),
                sender_email=contact_email,
                research_id=research_id
            )
            notifications.append(message)
            
            # Optional: Mark as notified so you don't repeat for this IP
            db.mark_notified(finding['id'])
        else:
            print(f"[-] No contacts found for {finding['ip']}. Manual lookup required.")

    return notifications