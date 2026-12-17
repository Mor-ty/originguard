"""The decision log: one JSON object per line, with targets masked."""

import json
import re
from datetime import UTC, datetime
from pathlib import Path


def mask(value: str) -> str:
    """Keep enough to investigate, not enough to leak: a***@acme.com, GB***."""
    if email := re.fullmatch(r"([\w.%+-])[\w.%+-]*@([\w.-]{1,80})", value):
        return f"{email[1]}***@{email[2]}"
    return value[:2] + "***" if len(value) > 6 else "***"


def write(path: Path, **entry: object) -> None:
    entry = {"time": datetime.now(UTC).isoformat(timespec="milliseconds"), **entry}
    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(entry) + "\n")
