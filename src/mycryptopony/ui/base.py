"""Reusable widgets and base screen for MyCryptoPony form screens."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path
from typing import Protocol, cast

from textual import on
from textual.app import ComposeResult
from textual.containers import Container, Horizontal, ScrollableContainer
from textual.content import Content
from textual.css.query import NoMatches
from textual.screen import ModalScreen, Screen
from textual.widget import Widget
from textual.widgets import Button, DirectoryTree, Footer, Header, Input, Label, Static

from mycryptopony.commands import sanitize_control
from mycryptopony.config import Config
from mycryptopony.inventory import append_record, record_from_report


class CockpitApp(Protocol):
    """Attributes the application shell exposes to its screens."""

    config: Config
    last_result: str


def screen_config(screen: Screen[None]) -> Config:
    """Return the app config, or defaults when a screen is tested standalone."""
    try:
        return getattr(screen.app, "config", Config())
    except AttributeError:
        return Config()


class ResultPanel(Static):
    """Persistent, colour-coded outcome panel shared by all form screens."""

    DEFAULT_CSS = """
    ResultPanel {
        height: auto;
        min-height: 3;
        padding: 0 1;
        border: round $primary;
        background: $panel;
    }
    ResultPanel.ok {
        border: round $success;
        color: $success;
    }
    ResultPanel.error {
        border: round $error;
        color: $error;
    }
    """

    message: str = ""
    ok: bool = True

    def __init__(self, *, id: str | None = None, classes: str | None = None) -> None:
        super().__init__("", markup=False, id=id, classes=classes)

    def on_mount(self) -> None:
        self.set_result(self.ok, self.message)

    def set_result(self, ok: bool, message: str) -> None:
        """Store and display the latest outcome as literal text."""
        self.ok = ok
        self.message = sanitize_control(message)
        self.update(Content.from_text(self.message or "No result yet", markup=False))
        self.set_class(ok, "ok")
        self.set_class(not ok, "error")


class ProgressPanel(Static):
    """Indeterminate live status: animated spinner, operation label and elapsed time."""

    DEFAULT_CSS = """
    ProgressPanel {
        height: auto;
        min-height: 2;
        padding: 0 1;
        background: $surface;
        color: $accent;
    }
    ProgressPanel.hidden {
        display: none;
    }
    """

    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self) -> None:
        super().__init__("", markup=False, id="progress", classes="hidden")
        self.message: str = ""
        self.active: bool = False
        self._label: str = ""
        self._started: float = 0.0
        self._frame: int = 0
        self._timer: object | None = None

    def start(self, label: str) -> None:
        """Show a live status for a long-running operation."""
        self.active = True
        self._label = label
        self._started = time.monotonic()
        self._frame = 0
        self.remove_class("hidden")
        self._render_status()
        self._timer = self.set_timer(0.2, self._tick)

    def _tick(self) -> None:
        if not self.active:
            return
        self._frame += 1
        self._render_status()
        self._timer = self.set_timer(0.2, self._tick)

    def _render_status(self) -> None:
        spinner = self.FRAMES[self._frame % len(self.FRAMES)]
        elapsed = time.monotonic() - self._started
        self.message = f"{spinner}  {self._label}  -  {elapsed:.1f}s"
        self.update(Content.from_text(sanitize_control(self.message), markup=False))

    def stop(self) -> None:
        """Hide the status and cancel its timer."""
        self.active = False
        if self._timer is not None:
            self._timer.stop()  # type: ignore[attr-defined]
            self._timer = None
        self.add_class("hidden")
        self.message = ""
        self.update(Content.from_text("", markup=False))


class BaseFormScreen(Screen[None]):
    """Common layout and feedback for the nine operation screens."""

    title: str = ""
    subtitle: str = ""
    initial_focus_id: str = ""
    _busy: bool = False

    BINDINGS = [
        ("ctrl+s", "submit", "Submit"),
        ("escape", "back", "Back"),
    ]

    def compose(self) -> ComposeResult:
        # Screen.__init__ resets .title to None; class attributes hold the labels.
        title = self.title or type(self).title or ""
        subtitle = self.subtitle or type(self).subtitle or ""
        yield Header()
        yield Container(
            Static(title, id="form_title", classes="form-title"),
            Static(subtitle, id="form_subtitle", classes="form-subtitle"),
            ScrollableContainer(self.create_form(), id="form_container"),
            ProgressPanel(),
            ResultPanel(id="result"),
            Horizontal(
                Button("Submit", id="submit", classes="primary-action"),
                Button("Back", id="back"),
                id="buttons",
            ),
            id="screen_container",
        )
        yield Footer()

    def on_mount(self) -> None:
        """Focus the designated field, or the first input as a fallback."""
        if self.initial_focus_id:
            selector = "#" + self.initial_focus_id.lstrip("#")
            try:
                self.query_one(selector).focus()
                return
            except NoMatches:
                pass
        for field in self.query(Input):
            field.focus()
            break

    def create_form(self) -> Widget:
        """Build the operation-specific fields."""
        return Label("Nothing to configure.")

    async def on_submit(self) -> None:
        """Validate input, run the command and call :meth:`show_result`."""

    def show_result(self, ok: bool, message: str) -> None:
        """Keep a sanitized outcome on screen, in the app and in the inventory.

        A screen popped during a long operation must not turn its own result into a crash.
        """
        text = sanitize_control(message)
        # A popped screen or a dead notifier must never break a result.
        with contextlib.suppress(Exception):
            self.query_one("#progress", ProgressPanel).stop()
            self.query_one("#result", ResultPanel).set_result(ok, text)
            self.notify(
                text,
                title="Done" if ok else "Failed",
                severity="information" if ok else "error",
                markup=False,
            )
        cast(CockpitApp, self.app).last_result = text
        # The inventory is a convenience index, never a blocker.
        with contextlib.suppress(Exception):
            record = record_from_report(type(self).title or "Operation", text, ok=ok)
            append_record(record)

    async def _run_submit(self) -> None:
        """Run an operation once, with one busy lock and no leftover secrets."""
        if self._busy:
            return
        self._busy = True
        widgets: tuple[Button, Button, ProgressPanel] | None = None
        try:
            widgets = (
                self.query_one("#submit", Button),
                self.query_one("#back", Button),
                self.query_one("#progress", ProgressPanel),
            )
            submit, back, progress = widgets
            submit.disabled = True
            back.disabled = True
            progress.start(f"Running {type(self).title or 'operation'}")
            try:
                await self.on_submit()
            except Exception as exc:
                self.show_result(False, "Operation failed: " + sanitize_control(str(exc)))
            finally:
                try:
                    for field in self.query(Input):
                        if field.password:
                            field.value = ""
                except NoMatches:
                    pass
        finally:
            if widgets is not None:
                submit, back, progress = widgets
                submit.disabled = False
                back.disabled = False
                progress.stop()
            self._busy = False

    @on(Button.Pressed, "#submit")
    async def _submit_pressed(self) -> None:
        await self._run_submit()

    @on(Input.Submitted)
    async def _input_submitted(self) -> None:
        await self._run_submit()

    async def action_submit(self) -> None:
        await self._run_submit()

    @on(Button.Pressed, "#back")
    def _back_pressed(self) -> None:
        self.action_back()

    def action_back(self) -> None:
        if self._busy:
            self.notify(
                "An operation is running; wait for it to finish",
                title="Busy",
                severity="warning",
                markup=False,
            )
            return
        self.app.pop_screen()


class PathInput(Horizontal):
    """Labelled input row with a Browse button that opens :class:`FilePickerModal`."""

    DEFAULT_CSS = """
    PathInput {
        height: auto;
        align: left middle;
        margin-bottom: 1;
    }
    PathInput Label.field-label {
        width: 24;
        color: $text-muted;
    }
    PathInput Input {
        width: 1fr;
    }
    PathInput Button.browse {
        width: auto;
        min-width: 10;
    }
    """

    def __init__(
        self,
        *,
        input_id: str,
        label: str = "",
        placeholder: str = "",
        directory_mode: bool = False,
    ) -> None:
        super().__init__()
        self._input_id = input_id
        self._label = label
        self._placeholder = placeholder
        self._directory_mode = directory_mode

    @property
    def value(self) -> str:
        return self.query_one(f"#{self._input_id}", Input).value

    @value.setter
    def value(self, new_value: str) -> None:
        self.query_one(f"#{self._input_id}", Input).value = new_value

    def compose(self) -> ComposeResult:
        if self._label:
            yield Label(self._label, classes="field-label")
        yield Input(placeholder=self._placeholder, id=self._input_id)
        yield Button("Browse", id=f"browse_{self._input_id}", classes="browse")

    @on(Button.Pressed)
    def _browse(self, event: Button.Pressed) -> None:
        if event.button.id != f"browse_{self._input_id}":
            return
        config = cast(CockpitApp, self.app).config
        self.app.push_screen(
            FilePickerModal(
                start_dir=config.start_dir,
                directory_mode=self._directory_mode,
            ),
            callback=self._set_path,
        )

    def _set_path(self, path: str | None) -> None:
        if path:
            self.value = path


class FilePickerModal(ModalScreen[str | None]):
    """Directory tree picker with Home / Volumes / Root shortcuts."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    DEFAULT_CSS = """
    FilePickerModal {
        align: center middle;
    }
    FilePickerModal > Container {
        width: 80%;
        height: 80%;
        padding: 1 2;
        border: round $accent;
        background: $panel;
    }
    FilePickerModal #picker_shortcuts {
        height: auto;
        margin-bottom: 1;
    }
    FilePickerModal #picker_tree {
        height: 1fr;
    }
    """

    def __init__(self, start_dir: str = "~", directory_mode: bool = False) -> None:
        root = Path(start_dir).expanduser()
        self.start_dir = str(root if root.is_dir() else Path.home())
        self.directory_mode = directory_mode
        super().__init__()

    def compose(self) -> ComposeResult:
        prompt = "Select folder:" if self.directory_mode else "Select file:"
        with Container(id="picker_dialog"):
            yield Static(prompt, id="picker_title", classes="section-title")
            with Horizontal(id="picker_shortcuts"):
                yield Button("Home", id="go_home")
                if Path("/Volumes").is_dir():
                    yield Button("Volumes", id="go_volumes")
                yield Button("Root", id="go_root")
                yield Button("Cancel", id="cancel")
            yield DirectoryTree(self.start_dir, id="picker_tree")

    @on(DirectoryTree.FileSelected)
    def _file_selected(self, event: DirectoryTree.FileSelected) -> None:
        if not self.directory_mode:
            self.dismiss(str(event.path))

    @on(DirectoryTree.DirectorySelected)
    def _directory_selected(self, event: DirectoryTree.DirectorySelected) -> None:
        if self.directory_mode:
            self.dismiss(str(event.path))

    def _go_to(self, path: Path) -> None:
        self.query_one("#picker_tree", DirectoryTree).path = str(path)

    @on(Button.Pressed, "#go_home")
    def _home(self) -> None:
        self._go_to(Path.home())

    @on(Button.Pressed, "#go_volumes")
    def _volumes(self) -> None:
        self._go_to(Path("/Volumes"))

    @on(Button.Pressed, "#go_root")
    def _root(self) -> None:
        self._go_to(Path("/"))

    @on(Button.Pressed, "#cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)
