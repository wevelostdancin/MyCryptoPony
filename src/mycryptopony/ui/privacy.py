"""Remove metadata with mat2."""

from __future__ import annotations

import asyncio

from textual.containers import Vertical
from textual.widget import Widget
from textual.widgets import Input, Static

from mycryptopony.commands import mat2_clean_file, resolve_path
from mycryptopony.ui.base import BaseFormScreen, PathInput, screen_config


class CleanScreen(BaseFormScreen):
    """Create a cleaned copy of a file; never modify the original."""

    title = "Clean"
    subtitle = "Create a metadata-free copy of a file."
    initial_focus_id = "#input-path"

    def create_form(self) -> Widget:
        return Vertical(
            Static(
                "A <name>.cleaned copy is created next to the original. "
                "The original file is left untouched."
            ),
            PathInput(
                input_id="input-path",
                label="File to clean",
                placeholder="Photo or document",
            ),
        )

    def on_mount(self) -> None:
        self.query_one("#input-path").focus()

    async def on_submit(self) -> None:
        config = screen_config(self)
        path_value = str(self.query_one("#input-path", Input).value).strip()

        if path_value == "":
            self.show_result(False, "Choose a file to clean.")
            return

        ok, msg = await asyncio.to_thread(
            mat2_clean_file, resolve_path(path_value), timeout=config.timeout_sec
        )
        self.show_result(ok, msg)
