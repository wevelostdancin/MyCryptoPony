"""Shell-only smoke tests for the MyCryptoPony Textual cockpit."""

from __future__ import annotations

import asyncio
import stat
from pathlib import Path
from typing import cast

import pytest
from textual.containers import Vertical
from textual.content import Content
from textual.widget import Widget
from textual.widgets import Button, Input, Static

from mycryptopony.app import MyCryptoPonyApp
from mycryptopony.commands import TOOLS, ToolStatus, sanitize_control
from mycryptopony.config import Config
from mycryptopony.inventory import InventoryRecord
from mycryptopony.ui.base import BaseFormScreen, ProgressPanel, ResultPanel
from mycryptopony.ui.doctor_screen import DoctorScreen
from mycryptopony.ui.main_screen import ACTIONS, MainScreen
from mycryptopony.ui.seal import SealScreen, UnsealScreen

REPORT = "age: ready\nmat2: missing - brew install mat2\n"


def _literal(panel: Static) -> Content:
    """Expose the Visual as Content so plain text and spans can be asserted."""
    return cast(Content, panel.visual)


@pytest.fixture(autouse=True)
def no_inventory_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep test runs from touching the real inventory index."""
    monkeypatch.setattr("mycryptopony.ui.base.append_record", lambda record: None)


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
            assert len(app.screen.query(".action-button")) == len(ACTIONS) == 11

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


def test_seal_and_unseal_shortcuts_open_screens() -> None:
    """s and u open the atomic bundle workflow screens."""

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("s")
            await pilot.pause()
            assert isinstance(app.screen, SealScreen)
            await pilot.press("escape")
            await pilot.pause()
            await pilot.press("u")
            await pilot.pause()
            assert isinstance(app.screen, UnsealScreen)
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, MainScreen)

    asyncio.run(scenario())


def test_encrypt_warns_about_harvest_now_decrypt_later() -> None:
    """A long shelf life produces a visible, honest PQ warning."""

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("1")
            await pilot.pause()
            field = app.screen.query_one("#shelf-life", Input)
            field.value = "10"
            await pilot.pause()
            warning = str(app.screen.query_one("#hndl-warning", Static).content)
            assert "not post-quantum safe" in warning
            field.value = "1"
            await pilot.pause()
            assert not str(app.screen.query_one("#hndl-warning", Static).content).strip()

    asyncio.run(scenario())


def test_submit_shows_live_progress_then_result() -> None:
    """A running operation shows a live status panel and clears it on completion."""

    observed: list[tuple[bool, str]] = []

    class SlowProbe(BaseFormScreen):
        title = "Slow"

        async def on_submit(self) -> None:
            panel = self.query_one("#progress", ProgressPanel)
            observed.append((not panel.has_class("hidden"), panel.message))
            await asyncio.sleep(0.35)
            observed.append((not panel.has_class("hidden"), panel.message))
            self.show_result(True, "finished")

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            app.push_screen(SlowProbe())
            await pilot.pause()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert observed[0][0] is True
            assert "Slow" in observed[0][1]
            assert observed[1][1] != observed[0][1]  # spinner/time keep updating
            assert app.screen.query_one("#result", ResultPanel).message == "finished"
            assert app.screen.query_one("#progress", ProgressPanel).has_class("hidden")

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


@pytest.mark.parametrize(
    "raw",
    [
        "[red]x[/] [link=https://example.com]y[/link] [/]",
        "before\x1b[31mRED\x1b[0m after\x07",
    ],
)
def test_result_panel_renders_literal_text(raw: str) -> None:
    """Markup brackets and terminal escapes stay visible as plain text."""
    expected = sanitize_control(raw)

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            app.push_screen(BaseFormScreen())
            await pilot.pause()
            panel = app.screen.query_one("#result", ResultPanel)
            panel.set_result(True, raw)
            await pilot.pause()
            assert _literal(panel).plain == expected
            assert _literal(panel).plain == panel.message
            assert _literal(panel).spans == []

    asyncio.run(scenario())


def test_progress_panel_renders_literal_text() -> None:
    """The live status uses the same literal, sanitized rendering path."""
    raw = "[red]working[/] \x1b[31mRED\x1b[0m"

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            app.push_screen(BaseFormScreen())
            await pilot.pause()
            panel = app.screen.query_one("#progress", ProgressPanel)
            panel.start(raw)
            await pilot.pause()
            assert "[red]" in _literal(panel).plain
            assert "\x1b" not in _literal(panel).plain
            assert _literal(panel).spans == []
            panel.stop()
            await pilot.pause()

    asyncio.run(scenario())


def test_show_result_sanitizes_and_notifies_without_markup(monkeypatch: pytest.MonkeyPatch) -> None:
    """Notifications carry the sanitized text and disable Textual markup."""
    calls: list[tuple[str, dict[str, object]]] = []

    def capture(self: BaseFormScreen, message: str, **kwargs: object) -> None:
        calls.append((message, kwargs))

    monkeypatch.setattr(BaseFormScreen, "notify", capture)
    raw = "[red]bad[/] \x1b[31mvalue\x1b[0m"

    class ProbeScreen(BaseFormScreen):
        title = "Probe"

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            app.push_screen(ProbeScreen())
            await pilot.pause()
            cast(BaseFormScreen, app.screen).show_result(False, raw)
            await pilot.pause()
            assert calls == [
                (sanitize_control(raw), {"title": "Failed", "severity": "error", "markup": False})
            ]
            assert app.last_result == sanitize_control(raw)
            assert app.screen.query_one("#result", ResultPanel).message == sanitize_control(raw)

    asyncio.run(scenario())


def test_back_is_refused_while_busy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Escape explains the busy state instead of dropping a running operation."""
    notices: list[str] = []

    def capture(self: BaseFormScreen, message: str, **kwargs: object) -> None:
        notices.append(message)

    monkeypatch.setattr(BaseFormScreen, "notify", capture)
    gate = asyncio.Event()

    class BusyProbe(BaseFormScreen):
        title = "Busy"

        async def on_submit(self) -> None:
            await gate.wait()
            self.show_result(True, "done")

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            app.push_screen(BusyProbe())
            await pilot.pause()
            screen = cast(BaseFormScreen, app.screen)
            # pilot.press waits for the action to finish, so start it in the background.
            running = asyncio.create_task(screen.action_submit())
            await pilot.pause()
            assert screen.query_one("#submit", Button).disabled is True
            assert screen.query_one("#back", Button).disabled is True

            await pilot.press("escape")
            await pilot.pause()
            assert app.screen is screen
            assert "An operation is running; wait for it to finish" in notices

            gate.set()
            await running
            await pilot.pause()
            assert screen.query_one("#submit", Button).disabled is False
            assert screen.query_one("#back", Button).disabled is False
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, MainScreen)

    asyncio.run(scenario())


def test_enter_in_input_submits_form() -> None:
    """Enter on a focused field runs the same submit path as Ctrl+S."""
    submitted: list[str] = []

    class EnterProbe(BaseFormScreen):
        title = "Enter"

        def create_form(self) -> Widget:
            return Input(id="name")

        async def on_submit(self) -> None:
            submitted.append("yes")
            self.show_result(True, "entered")

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            app.push_screen(EnterProbe())
            await pilot.pause()
            field = app.screen.query_one("#name", Input)
            assert field.has_focus
            await pilot.press("enter")
            await pilot.pause()
            assert submitted == ["yes"]
            assert app.last_result == "entered"

    asyncio.run(scenario())


def test_initial_focus_id_overrides_first_input() -> None:
    """Screens may name the field that should receive focus on mount."""

    class FocusProbe(BaseFormScreen):
        initial_focus_id = "second"

        def create_form(self) -> Widget:
            return Vertical(Input(id="first"), Input(id="second"))

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            app.push_screen(FocusProbe())
            await pilot.pause()
            assert app.screen.query_one("#second", Input).has_focus
            assert not app.screen.query_one("#first", Input).has_focus

    asyncio.run(scenario())


def test_password_inputs_are_cleared_after_submit() -> None:
    """Secrets stay in memory only for the duration of the operation."""

    class SecretProbe(BaseFormScreen):
        title = "Secret"

        def create_form(self) -> Widget:
            return Vertical(Input(id="secret", password=True), Input(id="plain"))

        async def on_submit(self) -> None:
            self.show_result(True, "ok")

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            app.push_screen(SecretProbe())
            await pilot.pause()
            app.screen.query_one("#secret", Input).value = "pw"
            app.screen.query_one("#plain", Input).value = "visible"
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert app.screen.query_one("#secret", Input).value == ""
            assert app.screen.query_one("#plain", Input).value == "visible"

    asyncio.run(scenario())


def test_submit_exception_becomes_sanitized_failure() -> None:
    """A crashing operation reports a failed result instead of escaping."""

    class BoomProbe(BaseFormScreen):
        title = "Boom"

        async def on_submit(self) -> None:
            raise ValueError("bad \x1b[31mvalue")

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            app.push_screen(BoomProbe())
            await pilot.pause()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert app.last_result == "Operation failed: bad value"
            assert app.screen.query_one("#result", ResultPanel).has_class("error")

    asyncio.run(scenario())


def test_failed_result_is_recorded_in_inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    """Failures reach the same inventory index as successes, with status=failed."""
    records: list[InventoryRecord] = []
    monkeypatch.setattr("mycryptopony.ui.base.append_record", records.append)

    class FailProbe(BaseFormScreen):
        title = "FailProbe"

        async def on_submit(self) -> None:
            self.show_result(False, "file is required")

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            app.push_screen(FailProbe())
            await pilot.pause()
            await pilot.press("ctrl+s")
            await pilot.pause()
            assert len(records) == 1
            record = records[0]
            assert record.status == "failed"
            assert record.operation == "FailProbe"
            assert record.headline == "file is required"

    asyncio.run(scenario())


def test_show_result_after_pop_does_not_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    """A late result updates app state and inventory even after its screen is gone."""
    records: list[InventoryRecord] = []
    monkeypatch.setattr("mycryptopony.ui.base.append_record", records.append)
    raw = "[red]late[/] \x1b[31mok"

    class LateProbe(BaseFormScreen):
        title = "Late"

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            app.push_screen(LateProbe())
            await pilot.pause()
            screen = cast(BaseFormScreen, app.screen)
            app.pop_screen()
            await pilot.pause()
            screen.show_result(True, raw)
            await pilot.pause()
            assert app.last_result == sanitize_control(raw)
            assert len(records) == 1
            assert records[0].status == "ok"
            assert isinstance(app.screen, MainScreen)

    asyncio.run(scenario())


def test_app_creates_private_config_without_overwriting(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The shell creates the config once, owner-only, and leaves edits intact."""
    config_file = tmp_path / "config" / "mycryptopony" / "config.json"
    monkeypatch.setattr("mycryptopony.config.config_path", lambda: config_file)

    def launch() -> None:
        async def scenario() -> None:
            app = MyCryptoPonyApp()
            async with app.run_test() as pilot:
                await pilot.pause()
                assert isinstance(app.screen, MainScreen)

        asyncio.run(scenario())

    launch()
    assert config_file.is_file()
    assert stat.S_IMODE(config_file.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(config_file.stat().st_mode) == 0o600

    marker = b'{"marker": "keep"}\n'
    config_file.write_bytes(marker)
    marked_mtime = config_file.stat().st_mtime_ns
    launch()
    assert config_file.read_bytes() == marker
    assert config_file.stat().st_mtime_ns == marked_mtime


def test_app_survives_inaccessible_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """A config directory that cannot be touched must not stop the app."""

    def fail() -> Path:
        raise OSError("read-only home")

    monkeypatch.setattr("mycryptopony.app.ensure_config", fail)

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            assert isinstance(app.screen, MainScreen)

    asyncio.run(scenario())


def test_last_result_is_rendered_literally() -> None:
    """A filename in the last result must never become a terminal hyperlink."""

    async def scenario() -> None:
        app = MyCryptoPonyApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            app.last_result = 'file [link="https://evil.example"]click[/link]'
            cast(MainScreen, app.screen)._refresh_last_result()
            await pilot.pause()
            widget = app.screen.query_one("#last_result", Static)
            visual = cast(Content, widget.visual)
            assert "[link=" in visual.plain
            assert visual.spans == []

    asyncio.run(scenario())
