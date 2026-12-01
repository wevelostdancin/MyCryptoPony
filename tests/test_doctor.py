"""Tests for the plain-text doctor report."""

import pytest

from mycryptopony import doctor as doctor_module
from mycryptopony.commands import TOOLS, ToolStatus
from mycryptopony.doctor import doctor_report


def test_report_has_one_line_per_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    statuses = [
        ToolStatus(name="age", path="/opt/homebrew/bin/age", hint="brew install age"),
        ToolStatus(name="minisign", path=None, hint="brew install minisign"),
        ToolStatus(name="mat2", path="/usr/local/bin/mat2", hint="brew install mat2"),
        ToolStatus(name="rhash", path=None, hint="brew install rhash"),
        ToolStatus(name="croc", path=None, hint="brew install croc"),
    ]
    monkeypatch.setattr(doctor_module, "check_tools", lambda: statuses)

    lines = doctor_report().splitlines()

    assert len(lines) == len(TOOLS)
    assert "age" in lines[0] and "OK" in lines[0] and "/opt/homebrew/bin/age" in lines[0]
    assert "brew install age" in lines[0]
    assert "minisign" in lines[1] and "MISSING" in lines[1]
    assert "not found" in lines[1] and "brew install minisign" in lines[1]


def test_report_uses_real_check_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("mycryptopony.commands.shutil.which", lambda name: None)

    report = doctor_report()

    for name in TOOLS:
        assert f"{name}:" in report
        assert "MISSING" in report
        assert f"brew install {name}" in report


def test_report_is_plain_text_without_ansi(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        doctor_module,
        "check_tools",
        lambda: [ToolStatus(name="age", path="/usr/bin/age", hint="brew install age")],
    )

    report = doctor_report()

    assert isinstance(report, str)
    assert "\x1b" not in report
    assert report.strip()
