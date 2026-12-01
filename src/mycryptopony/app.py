"""MyCryptoPony application: bindings, composition root and shared styling."""

from __future__ import annotations

from textual.app import App

from mycryptopony.config import Config, ensure_config, load_config
from mycryptopony.ui.doctor_screen import DoctorScreen
from mycryptopony.ui.main_screen import MainScreen


class MyCryptoPonyApp(App[None]):
    """Dark terminal cockpit for the five audited command-line tools."""

    BINDINGS = [("d", "doctor", "Doctor"), ("q", "quit", "Quit")]

    CSS = """
    Screen {
        background: $surface;
        color: $text;
    }
    Header {
        background: $panel;
        color: $text;
    }
    Footer {
        background: $panel;
        color: $text-muted;
    }
    Button {
        min-height: 3;
        border: round $border;
        background: $boost;
        color: $text;
    }
    Button:hover {
        background: $panel;
        border: round $accent;
    }
    Button:focus {
        border: heavy $accent;
        color: $accent;
        text-style: bold;
    }
    Button.primary-action {
        background: $accent;
        color: $surface;
        border: round $accent;
    }
    Button.primary-action:focus {
        background: $boost;
        color: $accent;
    }
    Input {
        border: round $border;
        background: $panel;
        color: $text;
    }
    Input:focus {
        border: round $accent;
    }
    DirectoryTree:focus {
        border: round $accent;
    }
    #app_title {
        color: $accent;
        text-style: bold;
        padding: 0 1;
    }
    #main_layout {
        height: 1fr;
    }
    #sidebar {
        width: 44%;
        padding: 0 1;
        border-right: solid $panel;
    }
    #content {
        width: 1fr;
        padding: 0 1;
    }
    .section-title {
        color: $accent;
        text-style: bold;
        margin-bottom: 1;
    }
    .action-row {
        height: auto;
    }
    .action-button {
        width: 22;
    }
    .action-description {
        width: 1fr;
        padding: 0 1;
        color: $text-muted;
    }
    .preview {
        height: auto;
        padding: 1;
        border: round $panel;
    }
    .status-strip {
        height: auto;
        margin-top: 1;
        color: $text-muted;
    }
    .last-result {
        height: auto;
        margin-top: 1;
        color: $accent;
    }
    #screen_container {
        height: 1fr;
        padding: 0 1;
    }
    .form-title {
        color: $accent;
        text-style: bold;
    }
    .form-subtitle {
        color: $text-muted;
    }
    .warning-hint {
        color: $warning;
    }
    .hint {
        color: $text-muted;
    }
    .field-label {
        color: $text-muted;
    }
    #form_container {
        height: 1fr;
    }
    #buttons {
        height: auto;
        margin-top: 1;
    }
    #doctor_container {
        height: 1fr;
        padding: 0 1;
    }
    #doctor_report {
        padding: 1;
        border: round $panel;
    }
    """

    config: Config
    last_result: str = ""

    def on_mount(self) -> None:
        self.config = load_config()
        try:
            ensure_config()
        except OSError:
            pass  # a read-only home must not prevent the app from starting
        self.push_screen(MainScreen())

    def action_doctor(self) -> None:
        self.push_screen(DoctorScreen())
