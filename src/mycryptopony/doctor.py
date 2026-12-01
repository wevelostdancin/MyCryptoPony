"""Plain-text report on the availability of the required CLI tools."""

from __future__ import annotations

from mycryptopony.commands import check_tools


def doctor_report() -> str:
    """Return one OK/MISSING line per tool, with path and brew hint."""
    lines: list[str] = []
    for status in check_tools():
        state = "OK" if status.path else "MISSING"
        location = status.path or "not found"
        lines.append(f"{status.name}: {state} ({location}) - {status.hint}")
    return "\n".join(lines) + "\n"
