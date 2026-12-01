"""Focused tests for the action form screens.

Screens are driven through their on_submit() coroutine with patched command
functions; real Textual widgets are used only for compose/focus and warning
checks. Paths are checked as resolved absolute paths, as the wrappers require.
"""

from __future__ import annotations

import asyncio
import sys
import types
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

import pytest
from textual.app import App, ComposeResult
from textual.widget import Widget
from textual.widgets import Input

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


class _StubPathInput(Widget):
    def __init__(
        self,
        *,
        input_id: str,
        label: str = "",
        placeholder: str = "",
        directory_mode: bool = False,
    ) -> None:
        super().__init__(id=input_id)
        self.value = ""


try:
    import mycryptopony.ui.base  # noqa: E402, F401
except ImportError:
    _stub_base = types.ModuleType("mycryptopony.ui.base")
    _stub_base.BaseFormScreen = object  # type: ignore[attr-defined]
    _stub_base.PathInput = _StubPathInput  # type: ignore[attr-defined]
    sys.modules["mycryptopony.ui.base"] = _stub_base

from mycryptopony.commands import resolve_path  # noqa: E402
from mycryptopony.config import Config  # noqa: E402
from mycryptopony.ui.crypto import HNDL_WARNING, DecryptScreen, EncryptScreen  # noqa: E402
from mycryptopony.ui.hashing import HashGenScreen, HashVerifyScreen  # noqa: E402
from mycryptopony.ui.privacy import CleanScreen  # noqa: E402
from mycryptopony.ui.seal import SealScreen, UnsealScreen  # noqa: E402
from mycryptopony.ui.signing import SignScreen, VerifyScreen  # noqa: E402
from mycryptopony.ui.transfer import BAD_CODE_MESSAGE, ReceiveScreen, SendScreen  # noqa: E402

TIMEOUT = 300  # Config().timeout_sec, used when no app config is patched in.


@pytest.fixture(autouse=True)
def no_inventory_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep test runs from touching the real inventory index."""
    monkeypatch.setattr("mycryptopony.ui.base.append_record", lambda record: None)


ALL_SCREENS = (
    EncryptScreen,
    DecryptScreen,
    SignScreen,
    VerifyScreen,
    HashGenScreen,
    HashVerifyScreen,
    CleanScreen,
    SendScreen,
    ReceiveScreen,
    SealScreen,
    UnsealScreen,
)

FOCUS_IDS: dict[type[Any], str] = {
    EncryptScreen: "#input-path",
    DecryptScreen: "#input-path",
    SignScreen: "#input-path",
    VerifyScreen: "#input-path",
    HashGenScreen: "#input-path",
    HashVerifyScreen: "#hash-path",
    CleanScreen: "#input-path",
    SendScreen: "#input-path",
    ReceiveScreen: "#code",
    SealScreen: "#payload-path",
    UnsealScreen: "#bundle-path",
}


def p(value: str) -> Path:
    """The same expansion the UI applies before calling a wrapper."""
    return resolve_path(value)


class _Field:
    def __init__(self, value: Any = "") -> None:
        self.value = value
        self.focused = False
        self.messages: list[str] = []

    def focus(self) -> None:
        self.focused = True

    def update(self, text: str) -> None:
        self.messages.append(text)
        self.value = text


def _screen(cls: type, **values: Any) -> Any:
    """Build a screen instance with fake queryable fields and result capture."""
    screen: Any = object.__new__(cls)
    fields = {f"#{key}": _Field(value) for key, value in values.items()}
    results: list[tuple[bool, str]] = []

    def query_one(selector: str, expected_type: type | None = None) -> _Field:
        return fields.setdefault(selector, _Field())

    def show_result(ok: bool, message: str) -> None:
        results.append((ok, message))

    screen.query_one = query_one
    screen.show_result = show_result
    screen.fields = fields
    screen.results = results
    return screen


def _submit(screen: Any) -> None:
    asyncio.run(screen.on_submit())


class _ScreenHost(App[None]):
    """Minimal app that mounts one screen so Textual widgets are live."""

    def __init__(self, screen: Any) -> None:
        super().__init__()
        self.screen_to_mount = screen

    def compose(self) -> ComposeResult:
        yield self.screen_to_mount


def _mounted_field(cls: type, selector: str, field_type: type) -> Any:
    """Read a field from a real, mounted form."""

    async def scenario() -> Any:
        screen = cls()
        async with _ScreenHost(screen).run_test():
            return screen.query_one(selector, field_type).value

    return asyncio.run(scenario())


class TestEncryptScreen:
    def test_passphrase_success(self) -> None:
        screen = _screen(
            EncryptScreen,
            **{"input-path": "/tmp/in.txt", "passphrase": "pw", "passphrase-confirm": "pw"},
        )
        with patch(
            "mycryptopony.ui.crypto.age_encrypt_file", return_value=(True, "Encrypted")
        ) as cmd:
            _submit(screen)
        assert screen.results == [(True, "Encrypted")]
        cmd.assert_called_once_with(
            p("/tmp/in.txt"),
            output_path=None,
            passphrase="pw",
            recipient=None,
            timeout=TIMEOUT,
        )

    def test_passphrase_with_spaces_is_kept_raw(self) -> None:
        screen = _screen(
            EncryptScreen,
            **{
                "input-path": "in.txt",
                "passphrase": "  a b  ",
                "passphrase-confirm": "  a b  ",
            },
        )
        with patch("mycryptopony.ui.crypto.age_encrypt_file", return_value=(True, "ok")) as cmd:
            _submit(screen)
        cmd.assert_called_once_with(
            p("in.txt"),
            output_path=None,
            passphrase="  a b  ",
            recipient=None,
            timeout=TIMEOUT,
        )

    def test_tilde_input_and_output_are_expanded(self) -> None:
        screen = _screen(
            EncryptScreen,
            **{"input-path": "~/in.txt", "output-path": "~/out.age", "recipient": "age1abc"},
        )
        with patch("mycryptopony.ui.crypto.age_encrypt_file", return_value=(True, "ok")) as cmd:
            _submit(screen)
        cmd.assert_called_once_with(
            p("~/in.txt"),
            output_path=p("~/out.age"),
            passphrase=None,
            recipient="age1abc",
            timeout=TIMEOUT,
        )

    def test_configured_timeout_is_forwarded(self) -> None:
        screen = _screen(
            EncryptScreen,
            **{"input-path": "in.txt", "passphrase": "pw", "passphrase-confirm": "pw"},
        )
        with (
            patch(
                "mycryptopony.ui.crypto.screen_config",
                return_value=Config(timeout_sec=17),
            ),
            patch("mycryptopony.ui.crypto.age_encrypt_file", return_value=(True, "ok")) as cmd,
        ):
            _submit(screen)
        assert cmd.call_args.kwargs["timeout"] == 17

    def test_recipient_and_output_success(self) -> None:
        screen = _screen(
            EncryptScreen,
            **{
                "input-path": "in.txt",
                "recipient": "age1abc",
                "output-path": "out.age",
            },
        )
        with patch("mycryptopony.ui.crypto.age_encrypt_file", return_value=(True, "ok")) as cmd:
            _submit(screen)
        cmd.assert_called_once_with(
            p("in.txt"),
            output_path=p("out.age"),
            passphrase=None,
            recipient="age1abc",
            timeout=TIMEOUT,
        )

    def test_mutually_exclusive_rejected(self) -> None:
        screen = _screen(
            EncryptScreen,
            **{
                "input-path": "in.txt",
                "passphrase": "pw",
                "passphrase-confirm": "pw",
                "recipient": "age1abc",
            },
        )
        with patch("mycryptopony.ui.crypto.age_encrypt_file") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        assert "both" in screen.results[0][1]
        cmd.assert_not_called()

    def test_missing_credential_rejected(self) -> None:
        screen = _screen(EncryptScreen, **{"input-path": "in.txt"})
        with patch("mycryptopony.ui.crypto.age_encrypt_file") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        cmd.assert_not_called()

    def test_mismatched_passphrase_rejected(self) -> None:
        screen = _screen(
            EncryptScreen,
            **{"input-path": "in.txt", "passphrase": "a", "passphrase-confirm": "b"},
        )
        with patch("mycryptopony.ui.crypto.age_encrypt_file") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        assert "match" in screen.results[0][1]
        cmd.assert_not_called()

    def test_missing_input_rejected(self) -> None:
        screen = _screen(EncryptScreen, passphrase="pw", **{"passphrase-confirm": "pw"})
        with patch("mycryptopony.ui.crypto.age_encrypt_file") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        cmd.assert_not_called()

    def test_hndl_warning_uses_config_threshold(self) -> None:
        screen = _screen(EncryptScreen, **{"shelf-life": "10"})
        screen._update_warning()
        assert screen.fields["#hndl-warning"].value == HNDL_WARNING
        screen.fields["#shelf-life"].value = "4"
        screen._update_warning()
        assert screen.fields["#hndl-warning"].value == ""

    def test_hndl_warning_falls_back_to_config_for_bad_number(self) -> None:
        screen = _screen(EncryptScreen, **{"shelf-life": "not a number"})
        screen._update_warning()
        assert screen.fields["#hndl-warning"].value == HNDL_WARNING


class TestDecryptScreen:
    def test_identity_success(self) -> None:
        screen = _screen(
            DecryptScreen,
            **{
                "input-path": "in.age",
                "identity-path": "key.txt",
                "output-path": "out.txt",
            },
        )
        with patch(
            "mycryptopony.ui.crypto.age_decrypt_file", return_value=(True, "Decrypted")
        ) as cmd:
            _submit(screen)
        assert screen.results == [(True, "Decrypted")]
        cmd.assert_called_once_with(
            p("in.age"),
            output_path=p("out.txt"),
            passphrase=None,
            identity=p("key.txt"),
            timeout=TIMEOUT,
        )

    def test_passphrase_success(self) -> None:
        screen = _screen(DecryptScreen, **{"input-path": "in.age", "passphrase": "pw"})
        with patch("mycryptopony.ui.crypto.age_decrypt_file", return_value=(True, "ok")) as cmd:
            _submit(screen)
        cmd.assert_called_once_with(
            p("in.age"), output_path=None, passphrase="pw", identity=None, timeout=TIMEOUT
        )

    def test_passphrase_with_spaces_is_kept_raw(self) -> None:
        screen = _screen(DecryptScreen, **{"input-path": "in.age", "passphrase": " p w "})
        with patch("mycryptopony.ui.crypto.age_decrypt_file", return_value=(True, "ok")) as cmd:
            _submit(screen)
        assert cmd.call_args.kwargs["passphrase"] == " p w "

    def test_both_credentials_rejected(self) -> None:
        screen = _screen(
            DecryptScreen,
            **{"input-path": "in.age", "passphrase": "pw", "identity-path": "key.txt"},
        )
        with patch("mycryptopony.ui.crypto.age_decrypt_file") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        cmd.assert_not_called()

    def test_neither_credential_rejected(self) -> None:
        screen = _screen(DecryptScreen, **{"input-path": "in.age"})
        with patch("mycryptopony.ui.crypto.age_decrypt_file") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        cmd.assert_not_called()


class TestSigningScreens:
    def test_sign_uses_configured_key(self) -> None:
        screen = _screen(SignScreen, **{"input-path": "doc.txt", "passphrase": "secret"})
        with (
            patch(
                "mycryptopony.ui.signing.load_config",
                return_value=Config(default_secret_key="sec.key"),
            ),
            patch(
                "mycryptopony.ui.signing.minisign_sign_file",
                return_value=(True, "Signature created"),
            ) as cmd,
        ):
            _submit(screen)
        assert screen.results == [(True, "Signature created")]
        cmd.assert_called_once_with(
            p("doc.txt"),
            sig_path=None,
            secret_key_path=str(p("sec.key")),
            passphrase="secret",  # pragma: allowlist secret
            timeout=TIMEOUT,
        )

    def test_sign_passphrase_with_spaces_is_kept_raw(self) -> None:
        screen = _screen(SignScreen, **{"input-path": "doc.txt", "passphrase": "  s e c  "})
        with (
            patch(
                "mycryptopony.ui.signing.load_config",
                return_value=Config(default_secret_key="sec.key"),
            ),
            patch(
                "mycryptopony.ui.signing.minisign_sign_file",
                return_value=(True, "ok"),
            ) as cmd,
        ):
            _submit(screen)
        assert cmd.call_args.kwargs["passphrase"] == "  s e c  "

    def test_sign_allows_passwordless_key(self) -> None:
        """A minisign key created with -W signs without a passphrase."""
        screen = _screen(SignScreen, **{"input-path": "doc.txt"})
        with patch(
            "mycryptopony.ui.signing.minisign_sign_file", return_value=(True, "signed")
        ) as cmd:
            _submit(screen)
        assert screen.results == [(True, "signed")]
        assert cmd.call_args.kwargs["passphrase"] == ""

    def test_verify_uses_configured_key(self) -> None:
        screen = _screen(VerifyScreen, **{"input-path": "doc.txt", "signature-path": "doc.minisig"})
        with (
            patch(
                "mycryptopony.ui.signing.load_config",
                return_value=Config(default_public_key="pub.key"),
            ),
            patch(
                "mycryptopony.ui.signing.minisign_verify_file",
                return_value=(True, "Signature valid"),
            ) as cmd,
        ):
            _submit(screen)
        assert screen.results == [(True, "Signature valid")]
        cmd.assert_called_once_with(
            p("doc.txt"),
            p("doc.minisig"),
            pub_key_path=str(p("pub.key")),
            timeout=TIMEOUT,
        )

    def test_verify_requires_signature(self) -> None:
        screen = _screen(VerifyScreen, **{"input-path": "doc.txt"})
        with patch("mycryptopony.ui.signing.minisign_verify_file") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        cmd.assert_not_called()


class TestHashingScreens:
    def test_generate_selected_algorithm(self) -> None:
        screen = _screen(HashGenScreen, **{"input-path": "doc.pdf", "algorithm": "blake3"})
        with patch("mycryptopony.ui.hashing.rhash_generate_hash", return_value=(True, "ok")) as cmd:
            _submit(screen)
        cmd.assert_called_once_with(p("doc.pdf"), "blake3", timeout=TIMEOUT)
        assert screen.results[0][0] is True

    def test_generate_falls_back_to_configured_algorithm(self) -> None:
        screen = _screen(HashGenScreen, **{"input-path": "doc.pdf", "algorithm": "md5"})
        with (
            patch(
                "mycryptopony.ui.hashing.load_config",
                return_value=Config(hash_algorithm="sha512"),
            ),
            patch("mycryptopony.ui.hashing.rhash_generate_hash", return_value=(True, "ok")) as cmd,
        ):
            _submit(screen)
        cmd.assert_called_once_with(p("doc.pdf"), "sha512", timeout=TIMEOUT)

    def test_generate_requires_path(self) -> None:
        screen = _screen(HashGenScreen, algorithm="sha512")
        with patch("mycryptopony.ui.hashing.rhash_generate_hash") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        cmd.assert_not_called()

    def test_verify_success(self) -> None:
        screen = _screen(
            HashVerifyScreen,
            **{"hash-path": "doc.sha512", "target-path": "doc.pdf"},
        )
        with patch(
            "mycryptopony.ui.hashing.rhash_verify_hash", return_value=(True, "matches")
        ) as cmd:
            _submit(screen)
        cmd.assert_called_once_with(p("doc.sha512"), p("doc.pdf"), timeout=TIMEOUT)
        assert screen.results == [(True, "matches")]

    def test_verify_requires_both_paths(self) -> None:
        screen = _screen(HashVerifyScreen, **{"hash-path": "doc.sha512"})
        with patch("mycryptopony.ui.hashing.rhash_verify_hash") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        cmd.assert_not_called()


class TestCleanScreen:
    def test_clean_success(self) -> None:
        screen = _screen(CleanScreen, **{"input-path": "photo.jpg"})
        with patch(
            "mycryptopony.ui.privacy.mat2_clean_file", return_value=(True, "cleaned")
        ) as cmd:
            _submit(screen)
        cmd.assert_called_once_with(p("photo.jpg"), timeout=TIMEOUT)
        assert screen.results == [(True, "cleaned")]

    def test_clean_requires_path(self) -> None:
        screen = _screen(CleanScreen)
        with patch("mycryptopony.ui.privacy.mat2_clean_file") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        cmd.assert_not_called()


class TestTransferScreens:
    def test_send_passes_configured_overwrite(self) -> None:
        screen = _screen(SendScreen, **{"input-path": "folder"})
        with (
            patch(
                "mycryptopony.ui.transfer.load_config",
                return_value=Config(croc_overwrite=True),
            ),
            patch("mycryptopony.ui.transfer.croc_send", return_value=(True, "sent")) as cmd,
        ):
            _submit(screen)
        cmd.assert_called_once_with(p("folder"), overwrite=True, timeout=TIMEOUT)
        assert screen.results == [(True, "sent")]

    def test_send_requires_path(self) -> None:
        screen = _screen(SendScreen)
        with patch("mycryptopony.ui.transfer.croc_send") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        cmd.assert_not_called()

    def test_receive_requires_confirmation(self) -> None:
        screen = _screen(ReceiveScreen, code="puma-moral-builder", confirm=False)
        with patch("mycryptopony.ui.transfer.croc_receive") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        assert "Confirm" in screen.results[0][1]
        cmd.assert_not_called()

    @pytest.mark.parametrize("code", ["not a code", "ab", "--evil", "a" * 65])
    def test_receive_rejects_bad_code(self, code: str) -> None:
        screen = _screen(ReceiveScreen, code=code, confirm=True)
        with patch("mycryptopony.ui.transfer.croc_receive") as cmd:
            _submit(screen)
        assert screen.results == [(False, BAD_CODE_MESSAGE)]
        cmd.assert_not_called()

    def test_receive_success_passes_overwrite(self) -> None:
        screen = _screen(ReceiveScreen, code="puma-moral-builder", confirm=True)
        with (
            patch(
                "mycryptopony.ui.transfer.load_config",
                return_value=Config(croc_overwrite=False),
            ),
            patch("mycryptopony.ui.transfer.croc_receive", return_value=(True, "received")) as cmd,
        ):
            _submit(screen)
        cmd.assert_called_once_with(
            "puma-moral-builder", overwrite=False, destination=None, timeout=TIMEOUT
        )
        assert screen.results == [(True, "received")]

    def test_receive_code_is_stripped(self) -> None:
        screen = _screen(ReceiveScreen, code="  puma-moral-builder  ", confirm=True)
        with (
            patch(
                "mycryptopony.ui.transfer.load_config",
                return_value=Config(croc_overwrite=False),
            ),
            patch("mycryptopony.ui.transfer.croc_receive", return_value=(True, "received")) as cmd,
        ):
            _submit(screen)
        assert cmd.call_args.args == ("puma-moral-builder",)

    def test_receive_destination_is_checked_and_passed(self, tmp_path: Path) -> None:
        destination = tmp_path / "incoming"
        destination.mkdir()
        screen = _screen(
            ReceiveScreen,
            code="puma-moral-builder",
            confirm=True,
            **{"destination-path": str(destination)},
        )
        with (
            patch(
                "mycryptopony.ui.transfer.load_config",
                return_value=Config(croc_overwrite=False),
            ),
            patch("mycryptopony.ui.transfer.croc_receive", return_value=(True, "received")) as cmd,
        ):
            _submit(screen)
        cmd.assert_called_once_with(
            "puma-moral-builder",
            overwrite=False,
            destination=p(str(destination)),
            timeout=TIMEOUT,
        )
        assert screen.results == [(True, "received")]

    def test_receive_destination_must_exist(self, tmp_path: Path) -> None:
        screen = _screen(
            ReceiveScreen,
            code="puma-moral-builder",
            confirm=True,
            **{"destination-path": str(tmp_path / "missing")},
        )
        with patch("mycryptopony.ui.transfer.croc_receive") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        assert "folder" in screen.results[0][1]
        cmd.assert_not_called()


class TestSealScreens:
    def test_seal_uses_config_defaults_and_raw_passphrases(self, tmp_path: Path) -> None:
        payload = tmp_path / "doc.txt"
        payload.write_text("data", encoding="utf-8")
        screen = _screen(
            SealScreen,
            **{
                "payload-path": str(payload),
                "output-path": str(tmp_path / "out.age"),
                "passphrase": "  p a s s  ",
                "passphrase-confirm": "  p a s s  ",
                "sign-passphrase": "  ",
                "shelf-life": "not a number",
            },
        )
        config = Config(
            pq_warning_years=7,
            default_secret_key="~/sec.key",
            timeout_sec=11,
        )
        with (
            patch("mycryptopony.ui.seal.screen_config", return_value=config),
            patch("mycryptopony.ui.seal.seal_file", return_value=(True, "sealed")) as cmd,
        ):
            _submit(screen)
        assert screen.results == [(True, "sealed")]
        cmd.assert_called_once_with(
            p(str(payload)),
            p(str(tmp_path / "out.age")),
            passphrase="  p a s s  ",
            recipient=None,
            secret_key=str(p("~/sec.key")),
            sign_passphrase="  ",
            shelf_life_years=7,
        )
        assert "timeout" not in cmd.call_args.kwargs  # seal_file has no timeout parameter

    def test_seal_numeric_shelf_life_and_explicit_key(self, tmp_path: Path) -> None:
        payload = tmp_path / "doc.txt"
        payload.write_text("data", encoding="utf-8")
        screen = _screen(
            SealScreen,
            **{
                "payload-path": str(payload),
                "secret-key": "~/other.key",
                "recipient": "age1abc",
                "shelf-life": "9",
            },
        )
        config = Config(pq_warning_years=7, default_secret_key="~/sec.key")
        with (
            patch("mycryptopony.ui.seal.screen_config", return_value=config),
            patch("mycryptopony.ui.seal.seal_file", return_value=(True, "sealed")) as cmd,
        ):
            _submit(screen)
        assert cmd.call_args.kwargs["shelf_life_years"] == 9
        assert cmd.call_args.kwargs["secret_key"] == str(p("~/other.key"))
        assert cmd.call_args.kwargs["sign_passphrase"] == ""
        assert cmd.call_args.kwargs["passphrase"] is None

    def test_seal_missing_payload_rejected(self, tmp_path: Path) -> None:
        screen = _screen(SealScreen, **{"payload-path": str(tmp_path / "absent")})
        with patch("mycryptopony.ui.seal.seal_file") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        cmd.assert_not_called()

    def test_seal_warning_matches_encrypt_warning(self) -> None:
        screen = _screen(SealScreen, **{"shelf-life": "10"})
        screen._update_warning()
        assert screen.fields["#hndl-warning"].value == HNDL_WARNING
        screen.fields["#shelf-life"].value = "4"
        screen._update_warning()
        assert screen.fields["#hndl-warning"].value == ""

    def test_unseal_resolves_all_paths_and_uses_default_key(self, tmp_path: Path) -> None:
        bundle = tmp_path / "doc.age"
        bundle.write_text("bundle", encoding="utf-8")
        identity = tmp_path / "id.txt"
        identity.write_text("identity", encoding="utf-8")
        screen = _screen(
            UnsealScreen,
            **{
                "bundle-path": str(bundle),
                "passphrase": " p w ",
                "identity-path": str(identity),
                "output-path": str(tmp_path / "restored.txt"),
            },
        )
        config = Config(default_public_key="~/pub.key")
        with (
            patch("mycryptopony.ui.seal.screen_config", return_value=config),
            patch("mycryptopony.ui.seal.unseal_file", return_value=(True, "unsealed")) as cmd,
        ):
            _submit(screen)
        assert screen.results == [(True, "unsealed")]
        cmd.assert_called_once_with(
            p(str(bundle)),
            p(str(tmp_path / "restored.txt")),
            passphrase=" p w ",
            identity=p(str(identity)),
            pub_key=str(p("~/pub.key")),
        )

    def test_unseal_without_public_key_passes_none(self, tmp_path: Path) -> None:
        bundle = tmp_path / "doc.age"
        bundle.write_text("bundle", encoding="utf-8")
        screen = _screen(UnsealScreen, **{"bundle-path": str(bundle)})
        with (
            patch("mycryptopony.ui.seal.screen_config", return_value=Config()),
            patch("mycryptopony.ui.seal.unseal_file", return_value=(False, "key required")) as cmd,
        ):
            _submit(screen)
        assert cmd.call_args.kwargs["pub_key"] is None
        assert screen.results == [(False, "key required")]

    def test_unseal_missing_bundle_rejected(self, tmp_path: Path) -> None:
        screen = _screen(UnsealScreen, **{"bundle-path": str(tmp_path / "absent")})
        with patch("mycryptopony.ui.seal.unseal_file") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        cmd.assert_not_called()


class TestScreenSmoke:
    @pytest.mark.parametrize("cls", ALL_SCREENS)
    def test_create_form_returns_widget(self, cls: type) -> None:
        async def scenario() -> Widget:
            async with App().run_test():
                return cast(Widget, cls().create_form())

        assert isinstance(asyncio.run(scenario()), Widget)

    @pytest.mark.parametrize("cls", ALL_SCREENS)
    def test_on_mount_focuses_first_field(self, cls: type) -> None:
        screen = _screen(cls)
        screen.on_mount()
        assert next(iter(screen.fields.values())).focused is True

    @pytest.mark.parametrize("cls", ALL_SCREENS)
    def test_initial_focus_id_is_declared(self, cls: type[Any]) -> None:
        assert cls.initial_focus_id == FOCUS_IDS[cls]

    @pytest.mark.parametrize("cls", [EncryptScreen, SealScreen])
    def test_shelf_life_starts_at_config_value(self, cls: type) -> None:
        module = "crypto" if cls is EncryptScreen else "seal"
        with patch(
            f"mycryptopony.ui.{module}.screen_config",
            return_value=Config(pq_warning_years=9),
        ):
            assert _mounted_field(cls, "#shelf-life", Input) == "9"

    def test_receive_form_has_optional_directory_field(self) -> None:
        from mycryptopony.ui.base import PathInput

        async def scenario() -> PathInput:
            screen = ReceiveScreen()
            async with _ScreenHost(screen).run_test():
                return screen.query_one("#destination-path").parent  # type: ignore[return-value]

        field = asyncio.run(scenario())
        assert isinstance(field, PathInput)
        assert field._directory_mode is True
