"""Send and receive files with croc."""

from __future__ import annotations

import asyncio

from textual.containers import Vertical
from textual.widget import Widget
from textual.widgets import Checkbox, Input, Label, Static

from mycryptopony.commands import croc_receive, croc_send, is_valid_croc_code, resolve_path
from mycryptopony.config import load_config
from mycryptopony.ui.base import BaseFormScreen, PathInput, screen_config

BAD_CODE_MESSAGE = "That does not look like a croc code (3-64 letters, digits or single hyphens)."


def _field(label: str, widget: Widget) -> Vertical:
    """A labelled row for a plain input."""
    return Vertical(Label(label), widget)


class SendScreen(BaseFormScreen):
    """Send a file or folder with croc."""

    title = "Send"
    subtitle = "Send a file or folder and share the code."
    initial_focus_id = "#input-path"

    def create_form(self) -> Widget:
        return Vertical(
            PathInput(
                input_id="input-path",
                label="File or folder to send",
                placeholder="Path to a file or folder",
            ),
        )

    def on_mount(self) -> None:
        self.query_one("#input-path").focus()

    async def on_submit(self) -> None:
        config = screen_config(self)
        path_value = str(self.query_one("#input-path", Input).value).strip()

        if path_value == "":
            self.show_result(False, "Choose a file or folder to send.")
            return

        ok, msg = await asyncio.to_thread(
            croc_send,
            resolve_path(path_value),
            overwrite=load_config().croc_overwrite,
            timeout=config.timeout_sec,
        )
        self.show_result(ok, msg)


class ReceiveScreen(BaseFormScreen):
    """Receive files with a croc code after explicit confirmation."""

    title = "Receive"
    subtitle = "Receive files from a croc code."
    initial_focus_id = "#code"

    def create_form(self) -> Widget:
        return Vertical(
            Static(
                "Warning: received files are written to the current directory "
                "unless a folder is chosen below. Use caution and confirm before transferring."
            ),
            _field("Croc code", Input(id="code", placeholder="puma-moral-builder")),
            PathInput(
                input_id="destination-path",
                label="Save to folder (optional)",
                directory_mode=True,
            ),
            Checkbox(
                "I understand and want to receive these files",
                id="confirm",
            ),
        )

    def on_mount(self) -> None:
        self.query_one("#code").focus()

    async def on_submit(self) -> None:
        config = screen_config(self)
        code = self.query_one("#code", Input).value.strip()
        confirmed = self.query_one("#confirm", Checkbox).value
        destination_value = str(self.query_one("#destination-path", Input).value).strip()

        if code == "":
            self.show_result(False, "Enter the croc code.")
            return
        if not is_valid_croc_code(code):
            self.show_result(False, BAD_CODE_MESSAGE)
            return
        if not confirmed:
            self.show_result(False, "Confirm the receive before continuing.")
            return

        destination = resolve_path(destination_value) if destination_value != "" else None
        if destination is not None and not destination.is_dir():
            self.show_result(False, "Choose an existing destination folder.")
            return

        ok, msg = await asyncio.to_thread(
            croc_receive,
            code,
            overwrite=load_config().croc_overwrite,
            destination=destination,
            timeout=config.timeout_sec,
        )
        self.show_result(ok, msg)
