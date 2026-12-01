"""Reusable widgets and base screen for MyCryptoPony form screens."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol, cast

from textual import on
from textual.app import ComposeResult
from textual.containers import Container, Horizontal, ScrollableContainer
from textual.screen import ModalScreen, Screen
from textual.widget import Widget
from textual.widgets import Button, DirectoryTree, Footer, Header, Input, Label, Static

from mycryptopony.config import Config


class CockpitApp(Protocol):
    """Attributes the application shell exposes to its screens."""

    config: Config
    last_result: str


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

    def on_mount(self) -> None:
        self.set_result(self.ok, self.message)

    def set_result(self, ok: bool, message: str) -> None:
        """Store and display the latest outcome."""
        self.ok = ok
        self.message = message
        self.update(message or "No result yet")
        self.set_class(ok, "ok")
        self.set_class(not ok, "error")


class BaseFormScreen(Screen[None]):
    """Common layout and feedback for the nine operation screens."""

    title: str = ""
    subtitle: str = ""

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
            ResultPanel(id="result"),
            Horizontal(
                Button("Submit", id="submit", classes="primary-action"),
                Button("Back", id="back"),
                id="buttons",
            ),
            id="screen_container",
        )
        yield Footer()

    def create_form(self) -> Widget:
        """Build the operation-specific fields."""
        return Label("Nothing to configure.")

    async def on_submit(self) -> None:
        """Validate input, run the command and call :meth:`show_result`."""

    def show_result(self, ok: bool, message: str) -> None:
        """Keep the outcome on screen, on the main screen and in a notification."""
        self.query_one("#result", ResultPanel).set_result(ok, message)
        cast(CockpitApp, self.app).last_result = message
        self.notify(
            message,
            title="Done" if ok else "Failed",
            severity="information" if ok else "error",
        )

    @on(Button.Pressed, "#submit")
    async def _submit_pressed(self) -> None:
        await self.on_submit()

    async def action_submit(self) -> None:
        await self.on_submit()

    @on(Button.Pressed, "#back")
    def _back_pressed(self) -> None:
        self.action_back()

    def action_back(self) -> None:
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
