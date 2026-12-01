"""Tests for the doctor report, version probes and warnings."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from mycryptopony import doctor as doctor_module
from mycryptopony.commands import TOOLS, ToolStatus
from mycryptopony.config import Config
from mycryptopony.doctor import (
    doctor_data,
    doctor_report,
    key_warnings,
    missing_tools,
    tool_version,
)


def _statuses() -> list[ToolStatus]:
    return [
        ToolStatus(name="age", path="/opt/homebrew/bin/age", hint="brew install age"),
        ToolStatus(name="minisign", path=None, hint="brew install minisign"),
        ToolStatus(name="mat2", path="/usr/local/bin/mat2", hint="brew install mat2"),
        ToolStatus(name="rhash", path=None, hint="brew install rhash"),
        ToolStatus(name="croc", path=None, hint="brew install croc"),
    ]


@pytest.fixture
def isolated_doctor(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    config = tmp_path / "config.json"
    monkeypatch.setattr(doctor_module, "config_path", lambda: config)
    monkeypatch.setattr(doctor_module, "load_config", lambda: Config())
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "empty-home")
    return config


def test_report_has_one_line_per_tool_with_versions(
    monkeypatch: pytest.MonkeyPatch, isolated_doctor: Path
) -> None:
    monkeypatch.setattr(doctor_module, "check_tools", _statuses)
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, b"age 1.1.1\nmore details\n", b"")

    monkeypatch.setattr(subprocess, "run", fake_run)

    lines = doctor_report().splitlines()
    tool_lines = [line for line in lines if line.split(":")[0] in TOOLS]

    assert len(tool_lines) == len(TOOLS)
    assert "age 1.1.1" in lines[0]
    assert "/opt/homebrew/bin/age" in lines[0]
    assert "brew install age" in lines[0]
    assert "minisign" in lines[1] and "MISSING" in lines[1]
    assert "not found" in lines[1] and "version unknown" in lines[1]
    assert len(calls) == 2
    assert {cmd[1] for cmd, _ in calls} == {"--version"}
    assert all(kwargs["timeout"] == 5 for _, kwargs in calls)
    assert all(kwargs["stdin"] == subprocess.DEVNULL for _, kwargs in calls)


def test_report_uses_real_check_tools(
    monkeypatch: pytest.MonkeyPatch, isolated_doctor: Path
) -> None:
    monkeypatch.setattr("mycryptopony.commands.shutil.which", lambda name: None)

    report = doctor_report()

    for name in TOOLS:
        assert f"{name}:" in report
        assert "MISSING" in report
        assert f"brew install {name}" in report


def test_version_uses_first_nonempty_sanitized_line(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(
            cmd, 0, b"\n\x1b[32mcroc v9.0\x1b[0m\nmore\n", b""
        ),
    )

    assert tool_version("croc", "/usr/bin/croc") == "croc v9.0"


def test_version_reads_stderr_and_handles_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, 1, b"", b"minisign 0.11\n"),
    )
    assert tool_version("minisign", "/usr/bin/minisign") == "minisign 0.11"

    def timeout(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        raise subprocess.TimeoutExpired(cmd, 5)

    monkeypatch.setattr(subprocess, "run", timeout)
    assert tool_version("age", "/usr/bin/age") == ""
    assert tool_version("age", "") == ""


def test_report_shows_config_path_and_validity(
    monkeypatch: pytest.MonkeyPatch, isolated_doctor: Path
) -> None:
    monkeypatch.setattr(doctor_module, "check_tools", lambda: [])

    report = doctor_report()
    assert f"config: MISSING ({isolated_doctor})" in report

    isolated_doctor.write_text("{}", encoding="utf-8")
    assert f"config: OK ({isolated_doctor})" in doctor_report()

    isolated_doctor.write_text("{bad json", encoding="utf-8")
    assert "config: INVALID" in doctor_report()


def test_doctor_data_shape_is_json_friendly(
    monkeypatch: pytest.MonkeyPatch, isolated_doctor: Path
) -> None:
    monkeypatch.setattr(doctor_module, "check_tools", _statuses)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, 0, b"age 1.1.1\n", b""),
    )

    data = doctor_data()

    assert set(data) == {"tools", "config", "warnings"}
    assert set(data["tools"][0]) == {"name", "path", "version", "ok"}
    assert data["tools"][0]["ok"] is True
    assert data["tools"][1]["ok"] is False
    assert set(data["config"]) == {"path", "valid", "state"}


def test_key_permission_warnings(
    monkeypatch: pytest.MonkeyPatch, isolated_doctor: Path, tmp_path: Path
) -> None:
    secret = tmp_path / "secret.key"
    secret.write_text("placeholder", encoding="utf-8")
    secret.chmod(0o644)
    minisign_dir = tmp_path / ".minisign"
    minisign_dir.mkdir()
    key = minisign_dir / "minisign.key"
    key.write_text("placeholder", encoding="utf-8")
    key.chmod(0o600)
    monkeypatch.setattr(
        doctor_module, "load_config", lambda: Config(default_secret_key=str(secret))
    )
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(doctor_module, "check_tools", lambda: [])

    warnings = key_warnings()
    assert any("WARN" in item and str(secret) in item for item in warnings)
    assert not any("minisign.key" in item for item in warnings)

    key.chmod(0o644)
    warnings = key_warnings()
    assert any("WARN" in item and "minisign.key" in item for item in warnings)
    assert len(warnings) == 2

    secret.chmod(0o600)
    key.chmod(0o600)
    assert key_warnings() == []


def test_report_is_plain_text_without_ansi(
    monkeypatch: pytest.MonkeyPatch, isolated_doctor: Path
) -> None:
    monkeypatch.setattr(
        doctor_module,
        "check_tools",
        lambda: [ToolStatus(name="age", path="/usr/bin/age", hint="brew install age")],
    )

    report = doctor_report()

    assert isinstance(report, str)
    assert "\x1b" not in report
    assert report.strip()


def test_missing_tools_reflects_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor_module, "check_tools", _statuses)
    assert missing_tools() is True

    monkeypatch.setattr(
        doctor_module,
        "check_tools",
        lambda: [ToolStatus(name=name, path="/usr/bin/" + name, hint="") for name in TOOLS],
    )
    assert missing_tools() is False
