"""Shell-only smoke tests for the MyCryptoPony Textual cockpit."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from textual.widget import Widget
from textual.widgets import Static

from mycryptopony.app import MyCryptoPonyApp
from mycryptopony.commands import TOOLS, ToolStatus
from mycryptopony.config import Config
from mycryptopony.ui.base import BaseFormScreen, ResultPanel
from mycryptopony.ui.doctor_screen import DoctorScreen
from mycryptopony.ui.main_screen import ACTIONS, MainScreen

REPORT = "age: ready\nmat2: missing - brew install mat2\n"


@pytest.fixture(autouse=True)
def stub_shell(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep config, tool checks and the doctor report independent of the host."""
    config = Config(start_dir=str(tmp_path))
    statuses = [
        ToolStatus(name=name, path=f"/usr/bin/{name}", hint=f"brew install {name}")
        for name in TOOLS
    ]
    monkeypatch.setattr("mycryptopony.app.load_config", lambda: config)
    monkeypatch.setattr("mycryptopony.ui.main_screen.check_tools", lambda: statuses)
    monkeypatch.setattr("mycryptopony.ui.doctor_screen.doctor_report", lambda: REPORT)


def test_app_mounts_main_screen() -> None:
    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            assert isinstance(app.screen, MainScreen)
            assert app.screen.query_one("#tool_status", Static).content
            assert app.screen.query_one("#last_result", Static).content
            assert len(app.screen.query(".action-button")) == len(ACTIONS) == 9

    asyncio.run(scenario())


def test_digit_bindings_call_open_action(monkeypatch: pytest.MonkeyPatch) -> None:
    """Digits dispatch to open_action without importing any form module."""
    calls: list[int] = []

    def record(self: MainScreen, index: int) -> None:
        calls.append(index)

    monkeypatch.setattr(MainScreen, "open_action", record)

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            for digit in "123456789":
                await pilot.press(digit)
                await pilot.pause()

    asyncio.run(scenario())
    assert calls == list(range(1, 10))


def test_action_buttons_call_open_action(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mouse clicks on the nine menu buttons dispatch like the digit bindings."""
    calls: list[int] = []

    def record(self: MainScreen, index: int) -> None:
        calls.append(index)

    monkeypatch.setattr(MainScreen, "open_action", record)

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.pause()
            for index in range(1, 10):
                await pilot.click(f"#action_{index}")
                await pilot.pause()

    asyncio.run(scenario())
    assert calls == list(range(1, 10))


def test_doctor_opens_and_closes() -> None:
    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("d")
            await pilot.pause()
            assert isinstance(app.screen, DoctorScreen)
            assert REPORT in str(app.screen.query_one("#doctor_report", Static).content)
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, MainScreen)

    asyncio.run(scenario())


def test_form_result_is_persistent_and_reaches_main_screen() -> None:
    """BaseFormScreen owns the result panel without needing a real form module."""

    class ProbeScreen(BaseFormScreen):
        title = "Probe"
        subtitle = "Shell contract"

        def create_form(self) -> Widget:
            return Static("field")

        async def on_submit(self) -> None:
            self.show_result(False, "file is required")

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            app.push_screen(ProbeScreen())
            await pilot.pause()
            await pilot.press("ctrl+s")
            await pilot.pause()
            panel = app.screen.query_one("#result", ResultPanel)
            assert panel.has_class("error")
            assert panel.message == "file is required" == app.last_result
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, MainScreen)
            assert "file is required" in str(app.screen.query_one("#last_result", Static).content)

    asyncio.run(scenario())
