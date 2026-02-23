from __future__ import annotations

from pathlib import Path
from typing import Iterable, List


def load_targets(path: str | None) -> List[str]:
    """Load newline-separated targets from a file, stripping comments and blanks."""
    if path is None:
        return []
    target_file = Path(path)
    if not target_file.exists():
        raise FileNotFoundError(f"Target file not found: {target_file}")

    entries: list[str] = []
    for line in target_file.read_text().splitlines():
        candidate = line.strip()
        if not candidate or candidate.startswith("#"):
            continue
        entries.append(candidate)
    # Deduplicate while keeping deterministic order.
    return sorted(set(entries))
