"""Plain-text and machine-readable report on the local installation."""

from __future__ import annotations

import json
import subprocess  # nosec B404
from pathlib import Path
from typing import TypedDict

from mycryptopony.commands import check_tools, sanitize_control
from mycryptopony.config import config_path, load_config

_VERSION_FLAGS = {
    "age": "--version",
    "minisign": "-v",
    "mat2": "--version",
    "rhash": "--version",
    "croc": "--version",
}
_VERSION_TIMEOUT = 5


class ToolInfo(TypedDict):
    """One tool's availability and detected version."""

    name: str
    path: str
    version: str
    ok: bool


class ConfigInfo(TypedDict):
    """Location and validity of the user config."""

    path: str
    valid: bool
    state: str


class DoctorData(TypedDict):
    """Structured payload shared by the CLI's text and JSON reports."""

    tools: list[ToolInfo]
    config: ConfigInfo
    warnings: list[str]


def tool_version(name: str, path: str) -> str:
    """Return the first non-empty, sanitised version line, or an empty string."""
    if not path:
        return ""
    flag = _VERSION_FLAGS.get(name, "--version")
    try:
        result = subprocess.run(  # nosec B603
            [path, flag],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=_VERSION_TIMEOUT,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    for output in (result.stdout, result.stderr):
        if not output:
            continue
        text = (
            output.decode("utf-8", errors="replace") if isinstance(output, bytes) else str(output)
        )
        for line in text.splitlines():
            if line.strip():
                return sanitize_control(line)
    return ""


def config_info() -> ConfigInfo:
    """Report the config path and whether it contains a JSON object."""
    path = config_path()
    try:
        data: object = json.loads(path.read_text(encoding="utf-8"))
        valid = isinstance(data, dict)
    except (OSError, ValueError, UnicodeError):
        valid = False
    if valid:
        state = "OK"
    else:
        state = "MISSING" if not path.exists() else "INVALID"
    return ConfigInfo(path=str(path), valid=valid, state=state)


def key_warnings() -> list[str]:
    """Warn about secret-key files readable or writable by group or others."""
    candidates = [load_config().default_secret_key, str(Path.home() / ".minisign" / "minisign.key")]
    warnings: list[str] = []
    seen: set[str] = set()
    for raw in candidates:
        if not raw:
            continue
        path = Path(raw).expanduser()
        location = str(path)
        if location in seen:
            continue
        seen.add(location)
        try:
            mode = path.stat().st_mode
        except OSError:
            continue
        if mode & 0o077:
            warnings.append(f"WARN: key file permissions too open ({sanitize_control(location)})")
    return warnings


def doctor_data() -> DoctorData:
    """Collect tool, config and warning details for both report formats."""
    tools = [
        ToolInfo(
            name=status.name,
            path=status.path or "",
            version=tool_version(status.name, status.path or ""),
            ok=bool(status.path),
        )
        for status in check_tools()
    ]
    return DoctorData(tools=tools, config=config_info(), warnings=key_warnings())


def missing_tools() -> bool:
    """Return True when at least one required tool is not on PATH."""
    return any(not status.path for status in check_tools())


def doctor_report() -> str:
    """Return one OK/MISSING line per tool, plus config state and warnings."""
    data = doctor_data()
    lines = [
        f"{tool['name']}: {'OK' if tool['ok'] else 'MISSING'} "
        f"({tool['path'] or 'not found'}, {tool['version'] or 'version unknown'}) "
        f"- brew install {tool['name']}"
        for tool in data["tools"]
    ]
    config = data["config"]
    lines.append(f"config: {config['state']} ({config['path']})")
    lines.extend(data["warnings"])
    return "\n".join(lines) + "\n"
