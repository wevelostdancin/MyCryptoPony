"""Home screen: eleven actions (nine tools plus Seal/Unseal), status and result."""

from __future__ import annotations

from importlib import import_module
from typing import ClassVar, cast

from textual import events, on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.screen import Screen
from textual.widgets import Button, Footer, Header, Static

from mycryptopony.commands import check_tools, sanitize_control

ACTIONS: tuple[tuple[str, str], ...] = (
    ("Encrypt", "Age: encrypt a file with a passphrase or recipient"),
    ("Decrypt", "Age: decrypt a file with a passphrase or identity"),
    ("Sign", "Minisign: create a detached signature"),
    ("Verify", "Minisign: check a file against its signature"),
    ("Hash Gen", "rhash: write a hash file next to the original"),
    ("Hash Verify", "rhash: compare a file with a saved hash"),
    ("Clean", "mat2: create a metadata-free copy"),
    ("Send", "croc: send a file or folder"),
    ("Receive", "croc: receive a file with a code"),
    ("Seal", "s: hash, sign, bundle and encrypt in one operation"),
    ("Unseal", "u: verify signature and hash, then restore a bundle"),
)

_SCREEN_SPECS: dict[int, tuple[str, str]] = {
    1: ("mycryptopony.ui.crypto", "EncryptScreen"),
    2: ("mycryptopony.ui.crypto", "DecryptScreen"),
    3: ("mycryptopony.ui.signing", "SignScreen"),
    4: ("mycryptopony.ui.signing", "VerifyScreen"),
    5: ("mycryptopony.ui.hashing", "HashGenScreen"),
    6: ("mycryptopony.ui.hashing", "HashVerifyScreen"),
    7: ("mycryptopony.ui.privacy", "CleanScreen"),
    8: ("mycryptopony.ui.transfer", "SendScreen"),
    9: ("mycryptopony.ui.transfer", "ReceiveScreen"),
    10: ("mycryptopony.ui.seal", "SealScreen"),
    11: ("mycryptopony.ui.seal", "UnsealScreen"),
}


class MainScreen(Screen[None]):
    """Keyboard-first launch pad; form modules are imported only on demand."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = cast(
        "list[Binding | tuple[str, str] | tuple[str, str, str]]",
        [
            (str(index), f"open_action({index})", name)
            for index, (name, _description) in enumerate(ACTIONS[:9], start=1)
        ]
        + [("s", "open_action(10)", "Seal"), ("u", "open_action(11)", "Unseal")],
    )

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static("MyCryptoPony  /  cryptographic toolkit", id="app_title")
        with Horizontal(id="main_layout"):
            with Vertical(id="sidebar"):
                yield Static("Actions", classes="section-title")
                with ScrollableContainer(id="action_list"):
                    for index, (name, description) in enumerate(ACTIONS, start=1):
                        with Horizontal(classes="action-row"):
                            key = {10: "s", 11: "u"}.get(index, str(index))
                            yield Button(
                                f"{key}. {name}",
                                id=f"action_{index}",
                                classes="action-button",
                            )
                            yield Static(description, classes="action-description")
            with Vertical(id="content"):
                yield Static("Preview", classes="section-title")
                yield Static("", id="preview", classes="preview")
                yield Static("", id="tool_status", classes="status-strip")
                # A tool report may carry a filename; never parse it as markup.
                yield Static("", id="last_result", classes="last-result", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self._show_preview(1)
        self._refresh_status()
        self._refresh_last_result()

    def _show_preview(self, index: int) -> None:
        name, description = ACTIONS[index - 1]
        lines = [name, "", description, "", f"Press {index} to open this tool."]
        self.query_one("#preview", Static).update(chr(10).join(lines))

    def _refresh_status(self) -> None:
        statuses = check_tools()
        parts = [
            (
                f"{status.name}: ready"
                if status.path
                else f"{status.name}: missing - brew install {status.name}"
            )
            for status in statuses
        ]
        self.query_one("#tool_status", Static).update(
            "Tools  |  " + ("   ".join(parts) if parts else "none detected")
        )

    def _refresh_last_result(self) -> None:
        last_result = str(getattr(self.app, "last_result", ""))
        summary = sanitize_control(last_result.splitlines()[0]) if last_result else ""
        self.query_one("#last_result", Static).update(
            f"Last result: {summary}" if summary else "Last result: none yet"
        )

    def open_action(self, index: int) -> None:
        """Lazily import and push the screen for the numbered action."""
        index = int(index)
        if not 1 <= index <= len(ACTIONS):
            return
        module_name, class_name = _SCREEN_SPECS[index]
        screen_class = cast(type[Screen[None]], getattr(import_module(module_name), class_name))
        self.app.push_screen(screen_class(), callback=self._on_action_closed)

    def _on_action_closed(self, _result: object) -> None:
        self._refresh_last_result()

    @on(Button.Pressed, ".action-button")
    def _action_pressed(self, event: Button.Pressed) -> None:
        """Mouse clicks dispatch to the same action as the digit bindings."""
        index = (event.button.id or "").removeprefix("action_")
        if index.isdigit():
            self.open_action(int(index))

    @on(events.ScreenResume)
    def _resumed(self) -> None:
        self._refresh_last_result()

    async def action_open_action(self, index: int) -> None:
        self.open_action(index)

    @on(events.DescendantFocus, "#action_list")
    def _focused_action(self, event: events.DescendantFocus) -> None:
        focused_id = event.widget.id or ""
        suffix = focused_id.removeprefix("action_")
        if suffix.isdigit():
            self._show_preview(int(suffix))
