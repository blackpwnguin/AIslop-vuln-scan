from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class ProbeTarget:
    host: str
    port: int


@dataclass
class ProbeResult:
    target: ProbeTarget
    status: Optional[int]
    headers: dict[str, str]
    body_snippet: Optional[str]
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.status is not None and self.error is None
