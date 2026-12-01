"""Encrypt and decrypt files with age."""

from __future__ import annotations

import asyncio
from pathlib import Path

from textual.containers import Vertical
from textual.widget import Widget
from textual.widgets import Input, Label

from mycryptopony.commands import age_decrypt_file, age_encrypt_file
from mycryptopony.ui.base import BaseFormScreen, PathInput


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
        )

    def on_mount(self) -> None:
        self.query_one("#input-path").focus()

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
