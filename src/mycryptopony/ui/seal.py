"""Seal and Unseal screens: one atomic sign + hash + bundle + encrypt workflow."""

from __future__ import annotations

import asyncio

from textual import on
from textual.containers import Vertical
from textual.widget import Widget
from textual.widgets import Input, Static

from mycryptopony.commands import resolve_path
from mycryptopony.seal import seal_file, unseal_file
from mycryptopony.ui.base import BaseFormScreen, PathInput, screen_config
from mycryptopony.ui.crypto import HNDL_WARNING


def _field(label: str, widget: Widget) -> Vertical:
    return Vertical(Static(label, classes="field-label"), widget)


class SealScreen(BaseFormScreen):
    """Create a signed and encrypted bundle from one file."""

    title = "Seal"
    subtitle = "Hash, sign, bundle and encrypt a file in one operation."
    initial_focus_id = "#payload-path"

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
                Input(id="shelf-life", value=str(config.pq_warning_years), placeholder="5"),
            ),
            Static("", id="hndl-warning", classes="warning-hint"),
        )

    def on_mount(self) -> None:
        base_mount = getattr(super(), "on_mount", None)
        if base_mount is not None:
            base_mount()
        self.query_one("#payload-path").focus()
        self._update_warning()

    @on(Input.Changed, "#shelf-life")
    def _shelf_life_changed(self) -> None:
        self._update_warning()

    def _update_warning(self) -> None:
        config = screen_config(self)
        try:
            years = int(self.query_one("#shelf-life", Input).value.strip())
        except ValueError:
            years = config.pq_warning_years
        warning = self.query_one("#hndl-warning", Static)
        if not hasattr(warning, "update"):
            return  # standalone screen harness without real widgets
        warning.update(HNDL_WARNING if years >= config.pq_warning_years else "")

    async def on_submit(self) -> None:
        config = screen_config(self)
        payload_value = str(self.query_one("#payload-path", Input).value).strip()
        if payload_value == "":
            self.show_result(False, "Choose an existing payload file.")
            return
        payload = resolve_path(payload_value)
        if not payload.is_file():
            self.show_result(False, "Choose an existing payload file.")
            return
        # Passphrases stay raw: a leading or trailing space can be part of a secret.
        passphrase = self.query_one("#passphrase", Input).value
        confirm = self.query_one("#passphrase-confirm", Input).value
        recipient = str(self.query_one("#recipient", Input).value).strip()
        if passphrase == "" and recipient == "":
            self.show_result(False, "Provide a passphrase or a recipient key.")
            return
        if passphrase != confirm:
            self.show_result(False, "Passphrases do not match.")
            return
        # Passwordless minisign keys are valid; an empty passphrase is passed as "".
        sign_passphrase = self.query_one("#sign-passphrase", Input).value

        output_value = str(self.query_one("#output-path", Input).value).strip()
        secret_value = (
            self.query_one("#secret-key", Input).value.strip() or config.default_secret_key
        )
        try:
            years = int(self.query_one("#shelf-life", Input).value.strip())
        except ValueError:
            years = config.pq_warning_years

        ok, message = await asyncio.to_thread(
            seal_file,
            payload,
            resolve_path(output_value) if output_value != "" else None,
            passphrase=passphrase or None,
            recipient=recipient or None,
            secret_key=str(resolve_path(secret_value)) if secret_value != "" else None,
            sign_passphrase=sign_passphrase,
            shelf_life_years=years,
        )
        self.show_result(ok, message)


class UnsealScreen(BaseFormScreen):
    """Decrypt a bundle, verify its signature and digest, then write the payload."""

    title = "Unseal"
    subtitle = "Verify a sealed bundle before restoring its payload."
    initial_focus_id = "#bundle-path"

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
        config = screen_config(self)
        bundle_value = str(self.query_one("#bundle-path", Input).value).strip()
        if bundle_value == "":
            self.show_result(False, "Choose an existing bundle.")
            return
        bundle = resolve_path(bundle_value)
        if not bundle.is_file():
            self.show_result(False, "Choose an existing bundle.")
            return
        passphrase = self.query_one("#passphrase", Input).value
        identity_value = str(self.query_one("#identity-path", Input).value).strip()
        identity = resolve_path(identity_value) if identity_value != "" else None
        if identity is not None and not identity.is_file():
            self.show_result(False, "Identity file not found.")
            return
        pub_value = (
            str(self.query_one("#pub-key-path", Input).value).strip() or config.default_public_key
        )
        output_value = str(self.query_one("#output-path", Input).value).strip()

        ok, message = await asyncio.to_thread(
            unseal_file,
            bundle,
            resolve_path(output_value) if output_value != "" else None,
            passphrase=passphrase or None,
            identity=identity,
            pub_key=str(resolve_path(pub_value)) if pub_value != "" else None,
        )
        self.show_result(ok, message)
