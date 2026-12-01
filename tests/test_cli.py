"""End-to-end tests for the mycryptopony command-line interface."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"


@pytest.fixture
def cli_env(tmp_path: Path) -> dict[str, str]:
    """Run the CLI with no external tools and an isolated HOME."""
    return {
        "PATH": "/usr/bin:/bin",
        "PYTHONPATH": str(SRC),
        "HOME": str(tmp_path),
        "LC_ALL": "C",
        "TERM": "dumb",
    }


def run_cli(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # nosec B603
        [sys.executable, "-m", "mycryptopony", *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def test_doctor_exits_one_with_missing_tools(cli_env: dict[str, str]) -> None:
    result = run_cli(cli_env, "--doctor")

    assert result.returncode == 1
    assert "age:" in result.stdout
    assert "MISSING" in result.stdout
    assert "config:" in result.stdout
    assert "Traceback" not in result.stderr


def test_doctor_json_is_machine_readable(cli_env: dict[str, str]) -> None:
    result = run_cli(cli_env, "--doctor", "--json")

    assert result.returncode == 1
    payload = json.loads(result.stdout)
    assert set(payload) == {"tools", "config", "warnings"}
    assert len(payload["tools"]) == 5
    assert set(payload["tools"][0]) == {"name", "path", "version", "ok"}
    assert payload["tools"][0]["ok"] is False
    assert set(payload["config"]) == {"path", "valid", "state"}
    assert isinstance(payload["warnings"], list)


def test_inventory_json_exits_zero(cli_env: dict[str, str]) -> None:
    result = run_cli(cli_env, "--inventory", "--json")

    assert result.returncode == 0
    assert json.loads(result.stdout) == []


def test_inventory_without_json_flag_is_unchanged(cli_env: dict[str, str]) -> None:
    result = run_cli(cli_env, "--inventory")

    assert result.returncode == 0
    assert json.loads(result.stdout) == []


def test_version_prints_version_and_exits_zero(cli_env: dict[str, str]) -> None:
    result = run_cli(cli_env, "--version")

    assert result.returncode == 0
    assert "0.1.0" in result.stdout


def test_json_requires_an_explicit_report_mode(cli_env: dict[str, str]) -> None:
    result = run_cli(cli_env, "--json")

    assert result.returncode == 2
    assert "--json requires --doctor or --inventory" in result.stderr
