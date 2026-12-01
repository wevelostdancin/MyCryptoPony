"""Local JSONL index of cryptographic operations (a CBOM-lite inventory).

The index is derived from operation reports; files remain the source of truth.
No passphrase, private key or encrypted payload is ever written here.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path


@dataclass(frozen=True)
class InventoryRecord:
    """One human- and machine-readable inventory entry."""

    operation: str
    tool: str = ""
    input_path: str = ""
    output_path: str = ""
    algorithm: str = ""
    key_id: str = ""
    headline: str = ""
    timestamp: str = ""


def inventory_path() -> Path:
    """Return the location of the local JSONL index."""
    return Path.home() / ".config" / "mycryptopony" / "inventory.jsonl"


_ROW_KEYS = (
    "Algorithm",
    "bytes before",
    "bytes after",
    "tool output",
    "hash file",
    "secret key",
    "public key",
    "recipient",
    "identity",
    "duration",
    "signature",
    "expected",
    "computed",
    "overwrite",
    "target",
    "input",
    "output",
    "digest",
    "method",
    "item",
    "code",
    "tool",
    "file",
)


def _rows(report: str) -> dict[str, str]:
    """Parse the labelled rows produced by commands._report()."""
    rows: dict[str, str] = {}
    for line in report.splitlines():
        stripped = line.strip()
        for key in _ROW_KEYS:
            if (
                stripped.startswith(key)
                and len(stripped) > len(key)
                and stripped[len(key)].isspace()
            ):
                rows[key] = stripped[len(key) :].strip()
                break
    return rows


def _safe_key_id(rows: dict[str, str]) -> str:
    """Keep only a non-secret identifier for the key that was used."""
    for key in ("recipient", "identity", "public key", "secret key"):
        value = rows.get(key, "")
        if value.startswith("age1"):
            return f"age1:{value[4:16]}"
        if value:
            return f"{key}:<stored locally>"
    method = rows.get("method", "")
    return method if method else "unknown"


def record_from_report(operation: str, report: str) -> InventoryRecord:
    """Derive an inventory record from a structured operation report."""
    rows = _rows(report)
    lines = report.splitlines()
    headline = lines[0] if lines else ""
    return InventoryRecord(
        operation=operation,
        tool=rows.get("tool", ""),
        input_path=rows.get("input", "").split(" - ")[0],
        output_path=rows.get("output", "").split(" - ")[0],
        algorithm=rows.get("Algorithm", rows.get("method", "")),
        key_id=_safe_key_id(rows),
        headline=headline,
        timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )


def append_record(record: InventoryRecord) -> None:
    """Append one JSON line, creating the index directory if needed."""
    path = inventory_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(asdict(record), ensure_ascii=False) + "\n")


def load_records() -> list[InventoryRecord]:
    """Read the index, skipping lines that are not valid records."""
    path = inventory_path()
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return []
    records: list[InventoryRecord] = []
    for line in lines:
        try:
            data = json.loads(line)
            if isinstance(data, dict):
                records.append(InventoryRecord(**data))
        except (ValueError, TypeError):
            continue
    return records


def records_as_json(records: list[InventoryRecord]) -> str:
    """Serialise records for agents and external verifiers."""
    return json.dumps([asdict(record) for record in records], indent=2, ensure_ascii=False)
