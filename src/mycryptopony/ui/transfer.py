"""Send and receive files with croc."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

from textual.containers import Vertical
from textual.widget import Widget
from textual.widgets import Checkbox, Input, Label, Static

from mycryptopony.commands import croc_receive, croc_send
from mycryptopony.config import load_config
from mycryptopony.ui.base import BaseFormScreen, PathInput

CODE_PATTERN = re.compile(r"^[A-Za-z]+-[A-Za-z]+-[A-Za-z]+$")


def _field(label: str, widget: Widget) -> Vertical:
    """A labelled row for a plain input."""
    return Vertical(Label(label), widget)


class SendScreen(BaseFormScreen):
    """Send a file or folder with croc."""

    title = "Send"
    subtitle = "Send a file or folder and share the code."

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
        path = str(self.query_one("#input-path", Input).value).strip()

        if not path:
            self.show_result(False, "Choose a file or folder to send.")
            return

        ok, msg = await asyncio.to_thread(
            croc_send, Path(path), overwrite=load_config().croc_overwrite
        )
        self.show_result(ok, msg)


class ReceiveScreen(BaseFormScreen):
    """Receive files with a croc code after explicit confirmation."""

    title = "Receive"
    subtitle = "Receive files from a croc code."

    def create_form(self) -> Widget:
        return Vertical(
            Static(
                "Warning: received files are written to the current directory. "
                "Use caution and confirm before transferring."
            ),
            _field("Croc code", Input(id="code", placeholder="puma-moral-builder")),
            Checkbox(
                "I understand and want to receive these files",
                id="confirm",
            ),
        )

    def on_mount(self) -> None:
        self.query_one("#code").focus()

    async def on_submit(self) -> None:
        code = self.query_one("#code", Input).value.strip()
        confirmed = self.query_one("#confirm", Checkbox).value

        if not code:
            self.show_result(False, "Enter the croc code.")
            return
        if not CODE_PATTERN.fullmatch(code):
            self.show_result(
                False, "That does not look like a croc code (three hyphen-separated words)."
            )
            return
        if not confirmed:
            self.show_result(False, "Confirm the receive before continuing.")
            return

        ok, msg = await asyncio.to_thread(
            croc_receive, code, overwrite=load_config().croc_overwrite
        )
        self.show_result(ok, msg)
