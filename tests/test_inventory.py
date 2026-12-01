"""Tests for the local cryptographic inventory index."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mycryptopony.inventory import (
    InventoryRecord,
    append_record,
    load_records,
    record_from_report,
    records_as_json,
)

REPORT = """Encrypted: /tmp/report.age
  tool          age
  method        passphrase
  input         /tmp/report.txt - 12 bytes
  output        /tmp/report.age - 20 bytes
  duration      0.01 s"""


def test_record_from_report_extracts_fields() -> None:
    record = record_from_report("Encrypt", REPORT)
    assert record.operation == "Encrypt"
    assert record.tool == "age"
    assert record.input_path == "/tmp/report.txt"
    assert record.output_path == "/tmp/report.age"
    assert record.algorithm == "passphrase"
    assert record.key_id == "passphrase"
    assert record.headline == "Encrypted: /tmp/report.age"
    assert record.timestamp


def test_record_never_stores_a_passphrase() -> None:
    report = REPORT + "\n  passphrase    hunter2"
    record = record_from_report("Encrypt", report)
    assert "hunter2" not in records_as_json([record])


def test_append_and_load_roundtrip(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("mycryptopony.inventory.inventory_path", lambda: tmp_path / "inv.jsonl")
    append_record(record_from_report("Encrypt", REPORT))
    append_record(record_from_report("Decrypt", REPORT))
    records = load_records()
    assert len(records) == 2
    assert records[0].operation == "Encrypt"
    assert records[1].operation == "Decrypt"


def test_load_skips_corrupt_lines(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = tmp_path / "inv.jsonl"
    path.write_text('{"operation": "Clean"}\nnot json\n', encoding="utf-8")
    monkeypatch.setattr("mycryptopony.inventory.inventory_path", lambda: path)
    assert [record.operation for record in load_records()] == ["Clean"]


def test_json_output_is_machine_readable() -> None:
    record = InventoryRecord(operation="Seal", tool="age", headline="Sealed")
    payload = json.loads(records_as_json([record]))
    assert payload[0]["operation"] == "Seal"
    assert set(payload[0]) >= {
        "operation",
        "tool",
        "input_path",
        "output_path",
        "key_id",
        "timestamp",
    }
