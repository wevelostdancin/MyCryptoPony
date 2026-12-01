"""Seal and Unseal screens: one atomic sign + hash + bundle + encrypt workflow."""

from __future__ import annotations

import asyncio
from pathlib import Path

from textual import on
from textual.containers import Vertical
from textual.widget import Widget
from textual.widgets import Input, Static

from mycryptopony.seal import seal_file, unseal_file
from mycryptopony.ui.base import BaseFormScreen, PathInput, screen_config


def _field(label: str, widget: Widget) -> Vertical:
    return Vertical(Static(label, classes="field-label"), widget)


class SealScreen(BaseFormScreen):
    """Create a signed and encrypted bundle from one file."""

    title = "Seal"
    subtitle = "Hash, sign, bundle and encrypt a file in one operation."

    def create_form(self) -> Widget:
        config = screen_config(self)
        return Vertical(
            PathInput(input_id="payload-path", label="Payload file", placeholder="File to seal"),
            _field(
                "Encryption passphrase (or use a recipient)",
                Input(id="passphrase", password=True, placeholder="Optional"),
            ),
            _field("Confirm passphrase", Input(id="passphrase-confirm", password=True)),
            _field("Recipient (age1...)", Input(id="recipient", placeholder="Optional")),
            PathInput(
                input_id="output-path",
                label="Bundle output (optional)",
                placeholder="Defaults to <file>.ponyseal.age",
            ),
            PathInput(
                input_id="secret-key",
                label="Minisign secret key",
                placeholder=config.default_secret_key or "~/.minisign/minisign.key",
            ),
            _field(
                "Signing passphrase",
                Input(id="sign-passphrase", password=True, placeholder="Minisign key passphrase"),
            ),
            _field(
                "Data shelf life (years)",
                Input(id="shelf-life", placeholder="5"),
            ),
            Static("", id="hndl-warning", classes="warning-hint"),
        )

    def on_mount(self) -> None:
        self.query_one("#payload-path").focus()
        self._update_warning()

    @on(Input.Changed, "#shelf-life")
    def _shelf_life_changed(self) -> None:
        self._update_warning()

    def _update_warning(self) -> None:
        try:
            years = int(self.query_one("#shelf-life", Input).value.strip())
        except ValueError:
            years = 0
        config = screen_config(self)
        warning = self.query_one("#hndl-warning", Static)
        if not hasattr(warning, "update"):
            return  # standalone screen harness without real widgets
        warning.update(
            "HNDL: X25519 and passphrase-based age are not post-quantum safe. "
            "Use a hybrid/PQ recipient for long-lived secrets."
            if years >= config.pq_warning_years
            else ""
        )

    async def on_submit(self) -> None:
        payload = Path(self.query_one("#payload-path", Input).value.strip()).expanduser()
        if not payload.is_file():
            self.show_result(False, "Choose an existing payload file.")
            return
        passphrase = self.query_one("#passphrase", Input).value.strip()
        confirm = self.query_one("#passphrase-confirm", Input).value.strip()
        recipient = self.query_one("#recipient", Input).value.strip()
        if not passphrase and not recipient:
            self.show_result(False, "Provide a passphrase or a recipient key.")
            return
        if passphrase != confirm:
            self.show_result(False, "Passphrases do not match.")
            return
        sign_passphrase = self.query_one("#sign-passphrase", Input).value.strip()
        if not sign_passphrase:
            self.show_result(False, "The signing passphrase is required.")
            return

        output_value = self.query_one("#output-path", Input).value.strip()
        secret_key = self.query_one("#secret-key", Input).value.strip() or None
        try:
            years = int(self.query_one("#shelf-life", Input).value.strip())
        except ValueError:
            years = screen_config(self).pq_warning_years

        ok, message = await asyncio.to_thread(
            seal_file,
            payload,
            Path(output_value).expanduser() if output_value else None,
            passphrase=passphrase or None,
            recipient=recipient or None,
            secret_key=secret_key,
            sign_passphrase=sign_passphrase,
            shelf_life_years=years,
        )
        self.show_result(ok, message)


class UnsealScreen(BaseFormScreen):
    """Decrypt a bundle, verify its signature and digest, then write the payload."""

    title = "Unseal"
    subtitle = "Verify a sealed bundle before restoring its payload."

    def create_form(self) -> Widget:
        config = screen_config(self)
        return Vertical(
            PathInput(
                input_id="bundle-path",
                label="Bundle (.ponyseal.age)",
                placeholder="Sealed bundle",
            ),
            _field("Decryption passphrase", Input(id="passphrase", password=True)),
            PathInput(
                input_id="identity-path",
                label="Identity file (optional)",
                placeholder="age identity",
            ),
            PathInput(
                input_id="pub-key-path",
                label="Minisign public key",
                placeholder=config.default_public_key or "~/.minisign/minisign.pub",
            ),
            PathInput(
                input_id="output-path",
                label="Restored output (optional)",
                placeholder="Defaults to original filename",
            ),
        )

    def on_mount(self) -> None:
        self.query_one("#bundle-path").focus()

    async def on_submit(self) -> None:
        bundle = Path(self.query_one("#bundle-path", Input).value.strip()).expanduser()
        if not bundle.is_file():
            self.show_result(False, "Choose an existing bundle.")
            return
        passphrase = self.query_one("#passphrase", Input).value.strip()
        identity_value = self.query_one("#identity-path", Input).value.strip()
        identity = Path(identity_value).expanduser() if identity_value else None
        if identity is not None and not identity.is_file():
            self.show_result(False, "Identity file not found.")
            return
        pub_value = self.query_one("#pub-key-path", Input).value.strip()
        output_value = self.query_one("#output-path", Input).value.strip()

        ok, message = await asyncio.to_thread(
            unseal_file,
            bundle,
            Path(output_value).expanduser() if output_value else None,
            passphrase=passphrase or None,
            identity=identity,
            pub_key=pub_value or None,
        )
        self.show_result(ok, message)
