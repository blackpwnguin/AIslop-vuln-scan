from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence

# Global user-agent used for all outbound requests to ensure transparency.
USER_AGENT = "AegisAgent-Research-Bot (contact: your-email@domain.com; research-id: 001)"

# Default ports associated with AI agent infrastructure.
DEFAULT_PORTS: tuple[int, ...] = (11434, 18789, 8000, 8080, 1234)

@dataclass(frozen=True)
class ScanConfig:
    """Runtime configuration for Aegis-Agent scans."""

    ports: Sequence[int] = DEFAULT_PORTS
    timeout: float = 5.0
    connection_limit: int = 100
    retry_attempts: int = 1
    user_agent: str = USER_AGENT
    db_path: str = "data/aegis_agent.db"
    verify_ssl: bool = False
    # Toggle to ensure we never attempt exploit actions; keep public to allow explicit checks.
    allow_exploit: bool = False
    extra_headers: dict[str, str] = field(default_factory=dict)

    def headers(self) -> dict[str, str]:
        """Return merged headers with the required research user-agent."""
        base = {"User-Agent": self.user_agent}
        if self.extra_headers:
            base.update(self.extra_headers)
        return base
