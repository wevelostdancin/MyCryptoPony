"""Generate and verify hashes with rhash."""

from __future__ import annotations

import asyncio

from textual.containers import Vertical
from textual.widget import Widget
from textual.widgets import Input, Label, Select

from mycryptopony.commands import resolve_path, rhash_generate_hash, rhash_verify_hash
from mycryptopony.config import load_config
from mycryptopony.ui.base import BaseFormScreen, PathInput, screen_config

ALGORITHMS = ("sha512", "blake3")


def _field(label: str, widget: Widget) -> Vertical:
    """A labelled row for a plain input."""
    return Vertical(Label(label), widget)


def _default_algorithm() -> str:
    algorithm = load_config().hash_algorithm
    return algorithm if algorithm in ALGORITHMS else "sha512"


class HashGenScreen(BaseFormScreen):
    """Write a hash file for a path."""

    title = "Hash Gen"
    subtitle = "Generate a SHA-512 or BLAKE3 hash file."
    initial_focus_id = "#input-path"

    def create_form(self) -> Widget:
        return Vertical(
            PathInput(input_id="input-path", label="File", placeholder="File to hash"),
            _field(
                "Algorithm",
                Select(
                    [("SHA-512", "sha512"), ("BLAKE3", "blake3")],
                    value=_default_algorithm(),
                    id="algorithm",
                ),
            ),
        )

    def on_mount(self) -> None:
        self.query_one("#input-path").focus()

    async def on_submit(self) -> None:
        config = screen_config(self)
        path_value = str(self.query_one("#input-path", Input).value).strip()
        algorithm = self.query_one("#algorithm", Select).value
        if algorithm not in ALGORITHMS:
            algorithm = _default_algorithm()

        if path_value == "":
            self.show_result(False, "Choose a file to hash.")
            return

        ok, msg = await asyncio.to_thread(
            rhash_generate_hash,
            resolve_path(path_value),
            algorithm,
            timeout=config.timeout_sec,
        )
        self.show_result(ok, msg)


class HashVerifyScreen(BaseFormScreen):
    """Compare a stored hash against a target file."""

    title = "Hash Verify"
    subtitle = "Verify a file against a stored hash file."
    initial_focus_id = "#hash-path"

    def create_form(self) -> Widget:
        return Vertical(
            PathInput(
                input_id="hash-path",
                label="Hash file",
                placeholder="e.g. document.pdf.sha512",
            ),
            PathInput(
                input_id="target-path",
                label="Target file",
                placeholder="File to check",
            ),
        )

    def on_mount(self) -> None:
        self.query_one("#hash-path").focus()

    async def on_submit(self) -> None:
        config = screen_config(self)
        hash_value = str(self.query_one("#hash-path", Input).value).strip()
        target_value = str(self.query_one("#target-path", Input).value).strip()

        if hash_value == "":
            self.show_result(False, "Choose the hash file.")
            return
        if target_value == "":
            self.show_result(False, "Choose the file to check.")
            return

        ok, msg = await asyncio.to_thread(
            rhash_verify_hash,
            resolve_path(hash_value),
            resolve_path(target_value),
            timeout=config.timeout_sec,
        )
        self.show_result(ok, msg)
