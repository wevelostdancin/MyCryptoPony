"""Local JSONL index of cryptographic operations (a CBOM-lite inventory).

The index is derived from operation reports; files remain the source of truth.
No passphrase, private key or encrypted payload is ever written here.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, fields
from datetime import datetime, timezone
from pathlib import Path

from mycryptopony.commands import sanitize_control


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
    schema_version: int = 2
    status: str = "ok"
    digest: str = ""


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
    "sha256",
    "payload",
    "bundle",
    "shelf life",
    "checks",
    "method",
    "item",
    "code",
    "tool",
    "file",
)

# Commands render rows as f"  {key:<13} {value}"; matching the exact column
# keeps a value containing newlines from being parsed as an extra row.
_ROW_PREFIXES = {key: f"  {key:<13} " for key in _ROW_KEYS}
_KNOWN_FIELDS = frozenset(field.name for field in fields(InventoryRecord))
# The croc code is a shared secret: never carry it into a stored record.
_IGNORED_ROW_KEYS = frozenset({"code"})
_RECEIVE_CODE_RE = re.compile(r"Receive code:\s*\S+")


def _clean(value: str) -> str:
    """Remove terminal escapes, control characters and line breaks from a field."""
    return sanitize_control(value).replace("\n", " ")


def _mask_receive_code(text: str) -> str:
    """Replace a croc receive code in visible text with a fixed placeholder."""
    return _RECEIVE_CODE_RE.sub("Receive code: ***", text)


def _rows(report: str) -> dict[str, str]:
    """Parse the labelled rows produced by commands._report()."""
    rows: dict[str, str] = {}
    for line in report.splitlines():
        for key, prefix in _ROW_PREFIXES.items():
            if line.startswith(prefix) and key not in rows:
                if key not in _IGNORED_ROW_KEYS:
                    rows[key] = _clean(line[len(prefix) :])
                break
    return rows


def _first_value(rows: dict[str, str], *keys: str) -> str:
    """Return the first present row value; lets Seal reports fill the same fields."""
    for key in keys:
        value = rows.get(key, "")
        if value:
            return value
    return ""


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


def _sanitize_record(record: InventoryRecord) -> InventoryRecord:
    """Return a copy with every string field sanitised to a single line."""
    return InventoryRecord(
        operation=_clean(record.operation),
        tool=_clean(record.tool),
        input_path=_clean(record.input_path),
        output_path=_clean(record.output_path),
        algorithm=_clean(record.algorithm),
        key_id=_clean(record.key_id),
        headline=_mask_receive_code(_clean(record.headline)),
        timestamp=_clean(record.timestamp),
        schema_version=record.schema_version,
        status=_clean(record.status),
        digest=_clean(record.digest),
    )


def record_from_report(operation: str, report: str, ok: bool = True) -> InventoryRecord:
    """Derive an inventory record from a structured operation report."""
    rows = _rows(report)
    lines = report.splitlines()
    if operation.lower().startswith("unseal"):
        input_row = _first_value(rows, "bundle", "input")
        output_row = _first_value(rows, "payload", "output")
    else:
        input_row = _first_value(rows, "input", "payload")
        output_row = _first_value(rows, "output", "bundle")
    return _sanitize_record(
        InventoryRecord(
            operation=operation,
            tool=rows.get("tool", ""),
            input_path=input_row.split(" - ")[0],
            output_path=output_row.split(" - ")[0],
            algorithm=_first_value(rows, "Algorithm", "method"),
            key_id=_safe_key_id(rows),
            headline=lines[0] if lines else "",
            timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            status="ok" if ok else "failed",
            digest=_first_value(rows, "digest", "sha256"),
        )
    )


def append_record(record: InventoryRecord) -> None:
    """Append one JSON line with owner-only permissions and a durable flush."""
    path = inventory_path()
    directory = path.parent
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    data = (json.dumps(asdict(_sanitize_record(record)), ensure_ascii=False) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.fchmod(fd, 0o600)
        written = 0
        while written < len(data):
            written += os.write(fd, data[written:])
        os.fsync(fd)
    finally:
        os.close(fd)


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
            data: object = json.loads(line)
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        known: dict[str, object] = {}
        for field in fields(InventoryRecord):
            if field.name not in _KNOWN_FIELDS or field.name not in data:
                continue
            value = data[field.name]
            if field.name == "schema_version":
                if isinstance(value, int) and not isinstance(value, bool):
                    known[field.name] = value
            elif isinstance(value, str):
                known[field.name] = _clean(value)
        try:
            records.append(InventoryRecord(**known))  # type: ignore[arg-type]
        except TypeError:
            continue
    return records


def records_as_json(records: list[InventoryRecord]) -> str:
    """Serialise records for agents and external verifiers."""
    return json.dumps([asdict(record) for record in records], indent=2, ensure_ascii=False)
