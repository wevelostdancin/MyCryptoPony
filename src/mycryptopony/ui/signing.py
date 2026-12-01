"""Sign and verify files with minisign."""

from __future__ import annotations

import asyncio
from pathlib import Path

from textual.containers import Vertical
from textual.widget import Widget
from textual.widgets import Input, Label

from mycryptopony.commands import minisign_sign_file, minisign_verify_file
from mycryptopony.config import load_config
from mycryptopony.ui.base import BaseFormScreen, PathInput


def _field(label: str, widget: Widget) -> Vertical:
    """A labelled row for a plain input."""
    return Vertical(Label(label), widget)


class SignScreen(BaseFormScreen):
    """Create a minisign signature for a file."""

    title = "Sign"
    subtitle = "Create a minisign signature with your secret key."

    def create_form(self) -> Widget:
        default_key = load_config().default_secret_key
        return Vertical(
            PathInput(input_id="input-path", label="File to sign", placeholder="File"),
            PathInput(
                input_id="signature-path",
                label="Signature file (optional)",
                placeholder="Leave empty for <file>.minisig",
            ),
            _field(
                "Secret key",
                Input(
                    id="secret-key",
                    placeholder=default_key or "Path to secret key",
                ),
            ),
            _field(
                "Passphrase",
                Input(id="passphrase", placeholder="Key passphrase", password=True),
            ),
        )

    def on_mount(self) -> None:
        self.query_one("#input-path").focus()

    async def on_submit(self) -> None:
        file_path = str(self.query_one("#input-path", Input).value).strip()
        sig_path = str(self.query_one("#signature-path", Input).value).strip()
        secret = (
            self.query_one("#secret-key", Input).value.strip() or load_config().default_secret_key
        )
        passphrase = self.query_one("#passphrase", Input).value.strip()

        if not file_path:
            self.show_result(False, "Choose a file to sign.")
            return
        if not passphrase:
            self.show_result(False, "Enter the secret key passphrase.")
            return

        ok, msg = await asyncio.to_thread(
            minisign_sign_file,
            Path(file_path),
            sig_path=Path(sig_path) if sig_path else None,
            secret_key_path=secret or None,
            passphrase=passphrase,
        )
        self.show_result(ok, msg)


class VerifyScreen(BaseFormScreen):
    """Verify a minisign signature against a file."""

    title = "Verify"
    subtitle = "Check a file against its minisign signature."

    def create_form(self) -> Widget:
        default_key = load_config().default_public_key
        return Vertical(
            PathInput(input_id="input-path", label="File to verify", placeholder="File"),
            PathInput(
                input_id="signature-path",
                label="Signature file",
                placeholder="Matching .minisig file",
            ),
            _field(
                "Public key",
                Input(id="public-key", placeholder=default_key or "Path to public key"),
            ),
        )

    def on_mount(self) -> None:
        self.query_one("#input-path").focus()

    async def on_submit(self) -> None:
        file_path = str(self.query_one("#input-path", Input).value).strip()
        sig_path = str(self.query_one("#signature-path", Input).value).strip()
        public = (
            self.query_one("#public-key", Input).value.strip() or load_config().default_public_key
        )

        if not file_path:
            self.show_result(False, "Choose a file to verify.")
            return
        if not sig_path:
            self.show_result(False, "Choose the signature file.")
            return

        ok, msg = await asyncio.to_thread(
            minisign_verify_file,
            Path(file_path),
            Path(sig_path),
            pub_key_path=public or None,
        )
        self.show_result(ok, msg)
