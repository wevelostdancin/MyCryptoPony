"""Tests for the local cryptographic inventory index."""

from __future__ import annotations

import json
import os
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


def test_record_carries_schema_version_status_and_digest() -> None:
    record = record_from_report("Encrypt", REPORT)

    assert record.schema_version == 2
    assert record.status == "ok"
    assert record.digest == ""


def test_record_from_failed_report_marks_status_and_keeps_digest() -> None:
    report = REPORT + "\n  digest        abc123\n"

    record = record_from_report("Hash", report, ok=False)

    assert record.status == "failed"
    assert record.digest == "abc123"


def test_record_sanitizes_every_string_field() -> None:
    report = (
        "Head\x1b[31mline\x1b[0m\n"
        "  tool          a\x00ge\n"
        "  input         /tmp/\x07x - 1 bytes\n"
        "  digest        ab\x1b]0;title\x07cd\n"
    )

    record = record_from_report("Clean", report)
    payload = records_as_json([record])

    assert record.headline == "Headline"
    assert record.tool == "age"
    assert "\x1b" not in payload
    assert "\x00" not in payload
    assert "\x07" not in payload


def test_multiline_report_values_do_not_create_new_fields() -> None:
    report = (
        "Hash done\n"
        "  tool          age\n"
        "  digest        abc\n"
        "  tool output   first\n"
        "  injected      value\n"
        "  digest        deadbeef\n"
    )

    record = record_from_report("Hash", report)

    assert record.tool == "age"
    assert record.digest == "abc"
    assert "injected" not in records_as_json([record])


def test_duplicate_row_cannot_override_first_value() -> None:
    report = "Hash done\n  tool          age\n  tool          evil\n"

    assert record_from_report("Hash", report).tool == "age"


def test_append_uses_owner_only_index_and_fsync(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "nested" / "inv.jsonl"
    synced: list[int] = []
    monkeypatch.setattr("mycryptopony.inventory.inventory_path", lambda: path)
    monkeypatch.setattr(os, "fsync", lambda fd: synced.append(fd))

    append_record(record_from_report("Encrypt", REPORT))

    assert path.is_file()
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    assert synced


def test_load_tolerates_old_and_unknown_fields(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "inv.jsonl"
    path.write_text(
        json.dumps({"operation": "Clean", "tool": "mat2", "legacy": 1})
        + "\n"
        + json.dumps(
            {
                "operation": "Hash",
                "status": "failed",
                "schema_version": "bad",
                "digest": 123,
                "future": True,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("mycryptopony.inventory.inventory_path", lambda: path)

    records = load_records()

    assert len(records) == 2
    assert records[0].schema_version == 2
    assert records[0].status == "ok"
    assert records[0].digest == ""
    assert not hasattr(records[0], "legacy")
    assert records[1].status == "failed"


def test_send_report_never_stores_receive_code(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    code = "puma-moral-builder"
    report = f"Send: 'Receive code: {code}'\n  tool          croc\n  code          {code}\n"
    record = record_from_report("Send", report)

    assert "Receive code: ***" in record.headline
    assert code not in records_as_json([record])

    path = tmp_path / "inv.jsonl"
    monkeypatch.setattr("mycryptopony.inventory.inventory_path", lambda: path)
    append_record(record)
    assert code not in path.read_text(encoding="utf-8")


def test_receive_report_never_stores_code_row() -> None:
    code = "puma-moral-builder"
    report = (
        "Received successfully\n"
        "  tool          croc\n"
        f"  code          {code}\n"
        "  duration      1.20 s\n"
    )

    record = record_from_report("Receive", report)
    payload = records_as_json([record])

    assert code not in payload
    assert "code" not in json.loads(payload)[0]


def test_seal_report_roundtrip_fills_paths_and_digest() -> None:
    """Seal reports use their own labels; the CBOM record must still be complete."""
    digest = "a" * 64
    report = (
        "Sealed: /tmp/doc.ponyseal.age\n"
        "  tool          age + minisign\n"
        "  payload       /tmp/doc.txt - 12 bytes\n"
        "  bundle        /tmp/doc.ponyseal.age\n"
        f"  sha256        {digest}\n"
        "  signature     minisign detached signature included\n"
        "  shelf life    5 years"
    )
    record = record_from_report("Seal", report)
    assert record.input_path == "/tmp/doc.txt"
    assert record.output_path == "/tmp/doc.ponyseal.age"
    assert record.digest == digest
    assert record.tool == "age + minisign"


def test_unseal_report_maps_bundle_to_input_and_payload_to_output() -> None:
    digest = "b" * 64
    report = (
        "Unsealed: /tmp/out.txt\n"
        "  tool          age + minisign\n"
        "  bundle        /tmp/doc.ponyseal.age\n"
        "  payload       /tmp/out.txt\n"
        f"  sha256        {digest}\n"
        "  public key    /tmp/pub.key\n"
        "  signature     valid\n"
        "  checks        signature + SHA-256 verified before writing"
    )
    record = record_from_report("Unseal", report)
    assert record.input_path == "/tmp/doc.ponyseal.age"
    assert record.output_path == "/tmp/out.txt"
    assert record.digest == digest
