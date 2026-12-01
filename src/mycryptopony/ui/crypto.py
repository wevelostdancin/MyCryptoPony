"""Encrypt and decrypt files with age."""

from __future__ import annotations

import asyncio
from pathlib import Path

from textual import on
from textual.containers import Vertical
from textual.widget import Widget
from textual.widgets import Input, Label, Static

from mycryptopony.commands import age_decrypt_file, age_encrypt_file
from mycryptopony.ui.base import BaseFormScreen, PathInput, screen_config


def _field(label: str, widget: Widget) -> Vertical:
    """A labelled row for a plain input."""
    return Vertical(Label(label), widget)


class EncryptScreen(BaseFormScreen):
    """Encrypt a file with either a passphrase or a recipient key."""

    title = "Encrypt"
    subtitle = "Encrypt a file with a passphrase or a recipient key."

    def create_form(self) -> Widget:
        return Vertical(
            PathInput(
                input_id="input-path",
                label="Input file",
                placeholder="File to encrypt",
            ),
            _field(
                "Passphrase",
                Input(id="passphrase", placeholder="Secret passphrase", password=True),
            ),
            _field(
                "Confirm passphrase",
                Input(id="passphrase-confirm", placeholder="Repeat passphrase", password=True),
            ),
            _field(
                "Recipient",
                Input(id="recipient", placeholder="age public key (recipient)"),
            ),
            PathInput(
                input_id="output-path",
                label="Output file (optional)",
                placeholder="Leave empty for <input>.age",
            ),
            _field(
                "Data shelf life (years)",
                Input(id="shelf-life", placeholder="5"),
            ),
            Static("", id="hndl-warning", classes="warning-hint"),
        )

    def on_mount(self) -> None:
        config = screen_config(self)
        self.query_one("#input-path").focus()
        self.query_one("#shelf-life", Input).value = str(config.pq_warning_years)
        self._update_warning()

    @on(Input.Changed, "#shelf-life")
    def _shelf_life_changed(self) -> None:
        self._update_warning()

    def _update_warning(self) -> None:
        """Warn honestly when the data outlives X25519's useful lifetime."""
        try:
            years = int(self.query_one("#shelf-life", Input).value.strip())
        except ValueError:
            years = 0
        config = screen_config(self)
        warning = self.query_one("#hndl-warning", Static)
        if not hasattr(warning, "update"):
            return  # standalone screen harness without real widgets
        if years >= config.pq_warning_years:
            warning.update(
                "HNDL: X25519 and passphrase-based age are not post-quantum safe. "
                "For multi-year secrecy use a hybrid/PQ recipient when available."
            )
        else:
            warning.update("")

    async def on_submit(self) -> None:
        input_path = str(self.query_one("#input-path", Input).value).strip()
        passphrase = self.query_one("#passphrase", Input).value.strip()
        confirm = self.query_one("#passphrase-confirm", Input).value.strip()
        recipient = self.query_one("#recipient", Input).value.strip()
        output = str(self.query_one("#output-path", Input).value).strip()

        if not input_path:
            self.show_result(False, "Choose an input file.")
            return
        if passphrase and recipient:
            self.show_result(False, "Use a passphrase or a recipient, not both.")
            return
        if not passphrase and not recipient:
            self.show_result(False, "Enter a passphrase or a recipient.")
            return
        if passphrase != confirm:
            self.show_result(False, "Passphrases do not match.")
            return

        ok, msg = await asyncio.to_thread(
            age_encrypt_file,
            Path(input_path),
            output_path=Path(output) if output else None,
            passphrase=passphrase or None,
            recipient=recipient or None,
        )
        self.show_result(ok, msg)


class DecryptScreen(BaseFormScreen):
    """Decrypt a file with a passphrase or an identity file."""

    title = "Decrypt"
    subtitle = "Decrypt a file with a passphrase or an identity file."

    def create_form(self) -> Widget:
        return Vertical(
            PathInput(
                input_id="input-path",
                label="Encrypted file",
                placeholder="File to decrypt",
            ),
            _field(
                "Passphrase",
                Input(id="passphrase", placeholder="Secret passphrase", password=True),
            ),
            PathInput(
                input_id="identity-path",
                label="Identity file (optional)",
                placeholder="age identity file",
            ),
            PathInput(
                input_id="output-path",
                label="Output file (optional)",
                placeholder="Leave empty to derive from input",
            ),
        )

    def on_mount(self) -> None:
        self.query_one("#input-path").focus()

    async def on_submit(self) -> None:
        input_path = str(self.query_one("#input-path", Input).value).strip()
        passphrase = self.query_one("#passphrase", Input).value.strip()
        identity = str(self.query_one("#identity-path", Input).value).strip()
        output = str(self.query_one("#output-path", Input).value).strip()

        if not input_path:
            self.show_result(False, "Choose an encrypted file.")
            return
        if passphrase and identity:
            self.show_result(False, "Use a passphrase or an identity file, not both.")
            return
        if not passphrase and not identity:
            self.show_result(False, "Enter a passphrase or choose an identity file.")
            return

        ok, msg = await asyncio.to_thread(
            age_decrypt_file,
            Path(input_path),
            output_path=Path(output) if output else None,
            passphrase=passphrase or None,
            identity=Path(identity) if identity else None,
        )
        self.show_result(ok, msg)
