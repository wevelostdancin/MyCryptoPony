"""Focused tests for the nine action form screens.

While the shell-provided base module is absent, a minimal stand-in is
registered in sys.modules. Screens are driven through their on_submit()
coroutine with patched command functions.
"""

from __future__ import annotations

import asyncio
import sys
import types
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from textual.widget import Widget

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

from mycryptopony.config import Config  # noqa: E402
from mycryptopony.ui.crypto import DecryptScreen, EncryptScreen  # noqa: E402
from mycryptopony.ui.hashing import HashGenScreen, HashVerifyScreen  # noqa: E402
from mycryptopony.ui.privacy import CleanScreen  # noqa: E402
from mycryptopony.ui.signing import SignScreen, VerifyScreen  # noqa: E402
from mycryptopony.ui.transfer import ReceiveScreen, SendScreen  # noqa: E402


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
)


class _Field:
    def __init__(self, value: Any = "") -> None:
        self.value = value
        self.focused = False

    def focus(self) -> None:
        self.focused = True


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
            Path("/tmp/in.txt"), output_path=None, passphrase="pw", recipient=None
        )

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
            Path("in.txt"), output_path=Path("out.age"), passphrase=None, recipient="age1abc"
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
            Path("in.age"),
            output_path=Path("out.txt"),
            passphrase=None,
            identity=Path("key.txt"),
        )

    def test_passphrase_success(self) -> None:
        screen = _screen(DecryptScreen, **{"input-path": "in.age", "passphrase": "pw"})
        with patch("mycryptopony.ui.crypto.age_decrypt_file", return_value=(True, "ok")) as cmd:
            _submit(screen)
        cmd.assert_called_once_with(
            Path("in.age"), output_path=None, passphrase="pw", identity=None
        )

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
            Path("doc.txt"),
            sig_path=None,
            secret_key_path="sec.key",  # pragma: allowlist secret
            passphrase="secret",  # pragma: allowlist secret
        )

    def test_sign_requires_passphrase(self) -> None:
        screen = _screen(SignScreen, **{"input-path": "doc.txt"})
        with patch("mycryptopony.ui.signing.minisign_sign_file") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
        assert "passphrase" in screen.results[0][1]
        cmd.assert_not_called()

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
        cmd.assert_called_once_with(Path("doc.txt"), Path("doc.minisig"), pub_key_path="pub.key")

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
        cmd.assert_called_once_with(Path("doc.pdf"), "blake3")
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
        cmd.assert_called_once_with(Path("doc.pdf"), "sha512")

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
        cmd.assert_called_once_with(Path("doc.sha512"), Path("doc.pdf"))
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
        cmd.assert_called_once_with(Path("photo.jpg"))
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
        cmd.assert_called_once_with(Path("folder"), overwrite=True)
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

    def test_receive_rejects_bad_code(self) -> None:
        screen = _screen(ReceiveScreen, code="not a code", confirm=True)
        with patch("mycryptopony.ui.transfer.croc_receive") as cmd:
            _submit(screen)
        assert screen.results[0][0] is False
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
        cmd.assert_called_once_with("puma-moral-builder", overwrite=False)
        assert screen.results == [(True, "received")]


class TestScreenSmoke:
    @pytest.mark.parametrize("cls", ALL_SCREENS)
    def test_create_form_returns_widget(self, cls: type) -> None:
        screen: Any = object.__new__(cls)
        assert isinstance(screen.create_form(), Widget)

    @pytest.mark.parametrize("cls", ALL_SCREENS)
    def test_on_mount_focuses_first_field(self, cls: type) -> None:
        screen = _screen(cls)
        screen.on_mount()
        assert next(iter(screen.fields.values())).focused is True
