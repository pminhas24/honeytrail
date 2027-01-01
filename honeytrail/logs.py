"""Reading Cowrie and Wazuh JSON-lines files without trusting their content."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from pathlib import Path

MAX_LINE = 1_000_000


def read_events(paths: Iterable[Path]) -> Iterator[dict]:
    """Yield one dict per valid line. Broken or oversized lines are skipped."""
    for path in paths:
        with open(path, "rb") as handle:
            while line := handle.readline(MAX_LINE):
                if not line.endswith(b"\n") and len(line) >= MAX_LINE:
                    # Skip the rest of an absurdly long line.
                    while (rest := handle.readline(MAX_LINE)) and not rest.endswith(b"\n"):
                        pass
                    continue
                try:
                    event = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if isinstance(event, dict):
                    yield event


def text(event: dict, key: str) -> str:
    """A field as a string, or "" if it is missing or has another type."""
    value = event.get(key)
    return value if isinstance(value, str) else ""


def schema(events: Iterable[dict]) -> dict[str, dict[str, str]]:
    """Event id -> {field name: JSON type}. Contains no values from the log."""
    result: dict[str, dict[str, str]] = {}
    for event in events:
        fields = result.setdefault(text(event, "eventid"), {})
        for key, value in event.items():
            fields[key] = type(value).__name__
    return {k: dict(sorted(v.items())) for k, v in sorted(result.items())}
