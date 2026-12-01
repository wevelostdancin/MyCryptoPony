"""Tests for the Seal/Unseal bundle workflow."""

from __future__ import annotations

import hashlib
import io
import json
import stat
import tarfile
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import IO, cast
from unittest.mock import patch

import pytest

from mycryptopony import seal as seal_module
from mycryptopony.seal import (
    MANIFEST_NAME,
    SEAL_SUFFIX,
    SIGNATURE_NAME,
    build_manifest,
    extract_bundle,
    seal_file,
    unseal_file,
    verify_payload,
)
from mycryptopony.seal import (
    _report as seal_report,
)


def _manifest_for(payload: Path) -> dict[str, object]:
    data = payload.read_bytes()
    return {
        "version": 1,
        "filename": payload.name,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "shelf_life_years": 5,
        "created_at": "2026-12-01T00:00:00+00:00",
    }


def _add_member(archive: tarfile.TarFile, name: str, content: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(content)
    archive.addfile(info, io.BytesIO(content))


def _make_tar(path: Path, payload: Path, manifest: dict[str, object], sig: bytes = b"sig") -> None:
    with tarfile.open(path, "w") as archive:
        for name, content in (
            (f"payload/{payload.name}", payload.read_bytes()),
            (MANIFEST_NAME, json.dumps(manifest).encode()),
            (SIGNATURE_NAME, sig),
        ):
            _add_member(archive, name, content)


def _manifest_only_tar(path: Path, manifest: object) -> None:
    """Build a minimal tar so rejection is attributable to manifest parsing."""
    with tarfile.open(path, "w") as archive:
        _add_member(archive, MANIFEST_NAME, json.dumps(manifest).encode())


def _decrypt_from(archive_path: Path) -> Callable[..., tuple[bool, str]]:
    def fake_decrypt(src: Path, dest: Path, **kwargs: object) -> tuple[bool, str]:
        assert src.name.endswith(".age")
        dest.write_bytes(archive_path.read_bytes())
        return True, "decrypted"

    return fake_decrypt


def _ready_bundle(tmp_path: Path, payload: Path) -> tuple[Path, Path]:
    """A real bundle file plus the tar that the mocked age call will reveal."""
    archive_path = tmp_path / "revealed.tar"
    _make_tar(archive_path, payload, _manifest_for(payload))
    bundle = tmp_path / "sealed" / "doc.ponyseal.age"
    bundle.parent.mkdir()
    bundle.write_bytes(b"encrypted")
    return bundle, archive_path


def test_build_manifest_hashes_payload(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    manifest = build_manifest(payload, 7)
    assert manifest["version"] == 1
    assert manifest["size"] == 5
    assert manifest["sha256"] == hashlib.sha256(b"hello").hexdigest()
    assert manifest["shelf_life_years"] == 7


def test_build_manifest_streams_large_payload(tmp_path: Path) -> None:
    payload = tmp_path / "big.bin"
    blob = b"p" * (5 * 1024 * 1024)
    payload.write_bytes(blob)
    manifest = build_manifest(payload, 1)
    assert manifest["size"] == len(blob)
    assert manifest["sha256"] == hashlib.sha256(blob).hexdigest()
    assert verify_payload(payload, manifest) is True


def test_hashing_never_reads_a_payload_whole(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")

    with patch.object(Path, "read_bytes", side_effect=AssertionError("whole-file read")):
        manifest = build_manifest(payload, 5)
        assert verify_payload(payload, manifest) is True


def test_verify_payload_detects_modification(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    manifest = _manifest_for(payload)
    assert verify_payload(payload, manifest) is True
    payload.write_bytes(b"tampered")
    assert verify_payload(payload, manifest) is False


def test_extract_bundle_rejects_path_traversal(tmp_path: Path) -> None:
    archive_path = tmp_path / "bundle.tar"
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    with tarfile.open(archive_path, "w") as archive:
        manifest = json.dumps(_manifest_for(payload)).encode()
        for name, data in ((MANIFEST_NAME, manifest), ("../escape.txt", b"escape")):
            _add_member(archive, name, data)
    dest = tmp_path / "out"
    ok, message = extract_bundle(archive_path, dest)
    assert ok is False
    assert "name" in message.lower() or "unsafe" in message.lower()


def test_extract_bundle_writes_known_members(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    manifest = _manifest_for(payload)
    archive_path = tmp_path / "bundle.tar"
    _make_tar(archive_path, payload, manifest)
    dest = tmp_path / "out"
    ok, _ = extract_bundle(archive_path, dest)
    assert ok is True
    assert (dest / "payload" / "doc.txt").read_bytes() == b"hello"
    assert json.loads((dest / "manifest.json").read_text()) == manifest


def test_extract_bundle_rejects_duplicate_manifest(tmp_path: Path) -> None:
    """The red-team PoC: a second manifest wins on disk but must be refused."""
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    good = json.dumps(_manifest_for(payload)).encode()
    # The second manifest carries a traversal filename; neither copy may be
    # trusted because the member name itself appears twice.
    evil = json.dumps({**_manifest_for(payload), "filename": "../../etc/passwd"}).encode()
    archive_path = tmp_path / "dup.tar"
    with tarfile.open(archive_path, "w") as archive:
        _add_member(archive, MANIFEST_NAME, good)
        _add_member(archive, MANIFEST_NAME, evil)
        _add_member(archive, SIGNATURE_NAME, b"sig")
        _add_member(archive, "payload/doc.txt", b"hello")

    dest = tmp_path / "out"
    ok, message = extract_bundle(archive_path, dest)
    assert ok is False
    assert message == f"Duplicate member in bundle: {MANIFEST_NAME}"
    assert not dest.exists()


def test_extract_bundle_rejects_duplicate_payload(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    archive_path = tmp_path / "dup.tar"
    with tarfile.open(archive_path, "w") as archive:
        _add_member(archive, MANIFEST_NAME, json.dumps(_manifest_for(payload)).encode())
        _add_member(archive, SIGNATURE_NAME, b"sig")
        _add_member(archive, "payload/doc.txt", b"hello")
        _add_member(archive, "payload/doc.txt", b"evil")

    ok, message = extract_bundle(archive_path, tmp_path / "out")
    assert ok is False
    assert message == "Duplicate member in bundle: payload/doc.txt"


@pytest.mark.parametrize("manifest", [[], None, "text", 42, True])
def test_extract_bundle_rejects_non_dict_manifest(tmp_path: Path, manifest: object) -> None:
    archive_path = tmp_path / "bad.tar"
    _manifest_only_tar(archive_path, manifest)
    ok, message = extract_bundle(archive_path, tmp_path / "out")
    assert ok is False
    assert message == "Manifest is not a JSON object"


@pytest.mark.parametrize("version", [None, 0, 2, "1", True, 1.0])
def test_extract_bundle_rejects_bad_version(tmp_path: Path, version: object) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    manifest = {**_manifest_for(payload), "version": version}
    archive_path = tmp_path / "bad.tar"
    _manifest_only_tar(archive_path, manifest)
    ok, message = extract_bundle(archive_path, tmp_path / "out")
    assert ok is False
    assert "Unsupported manifest version" in message


@pytest.mark.parametrize(
    "bad",
    [
        "",
        ".",
        "..",
        "dir/file.txt",
        "dir\\file.txt",
        "a\x00b",
        "a" * 300,
        "\x1b[31m",
    ],
)
def test_extract_bundle_rejects_unsafe_filename(tmp_path: Path, bad: str) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    manifest = {**_manifest_for(payload), "filename": bad}
    archive_path = tmp_path / "bad.tar"
    _manifest_only_tar(archive_path, manifest)
    ok, message = extract_bundle(archive_path, tmp_path / "out")
    assert ok is False
    assert message == "Unsafe manifest filename"


@pytest.mark.parametrize("bad_size", [-1, 1.5, "5", True, None])
def test_extract_bundle_rejects_bad_size(tmp_path: Path, bad_size: object) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    archive_path = tmp_path / "bad.tar"
    _manifest_only_tar(archive_path, {**_manifest_for(payload), "size": bad_size})
    ok, message = extract_bundle(archive_path, tmp_path / "out")
    assert ok is False
    assert message == "Invalid manifest size"


@pytest.mark.parametrize("bad_digest", [None, "", "abc", 123, "z" * 64, "A" * 63])
def test_extract_bundle_rejects_bad_sha256(tmp_path: Path, bad_digest: object) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    archive_path = tmp_path / "bad.tar"
    _manifest_only_tar(archive_path, {**_manifest_for(payload), "sha256": bad_digest})
    ok, message = extract_bundle(archive_path, tmp_path / "out")
    assert ok is False
    assert message == "Invalid manifest sha256"


def test_extract_bundle_rejects_payload_larger_than_manifest(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    manifest = {**_manifest_for(payload), "size": 4}
    archive_path = tmp_path / "bad.tar"
    with tarfile.open(archive_path, "w") as archive:
        _add_member(archive, MANIFEST_NAME, json.dumps(manifest).encode())
        _add_member(archive, SIGNATURE_NAME, b"sig")
        _add_member(archive, "payload/doc.txt", b"hello")

    ok, message = extract_bundle(archive_path, tmp_path / "out")
    assert ok is False
    assert "exceeds manifest size" in message.lower()


def test_extract_bundle_rejects_missing_payload_member(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    archive_path = tmp_path / "bad.tar"
    with tarfile.open(archive_path, "w") as archive:
        _add_member(archive, MANIFEST_NAME, json.dumps(_manifest_for(payload)).encode())
        _add_member(archive, SIGNATURE_NAME, b"sig")
        _add_member(archive, "payload/other.txt", b"hello")

    ok, message = extract_bundle(archive_path, tmp_path / "out")
    assert ok is False
    assert "unsafe member name" in message.lower()


def test_extract_bundle_rejects_symlink_member(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    archive_path = tmp_path / "bad.tar"
    with tarfile.open(archive_path, "w") as archive:
        _add_member(archive, MANIFEST_NAME, json.dumps(_manifest_for(payload)).encode())
        _add_member(archive, SIGNATURE_NAME, b"sig")
        _add_member(archive, "payload/doc.txt", b"hello")
        info = tarfile.TarInfo("extra")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        archive.addfile(info)

    ok, message = extract_bundle(archive_path, tmp_path / "out")
    assert ok is False
    assert "unsafe member name" in message.lower()


def test_extract_bundle_uses_private_permissions(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    archive_path = tmp_path / "bundle.tar"
    _make_tar(archive_path, payload, _manifest_for(payload))
    dest = tmp_path / "out"

    assert extract_bundle(archive_path, dest)[0] is True
    assert stat.S_IMODE(dest.stat().st_mode) == 0o700
    assert stat.S_IMODE((dest / "payload").stat().st_mode) == 0o700
    for name in (MANIFEST_NAME, SIGNATURE_NAME, "payload/doc.txt"):
        assert stat.S_IMODE((dest / name).stat().st_mode) == 0o600


def test_seal_signs_before_encrypting_and_removes_plaintext_tar(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    output = tmp_path / ("doc.txt" + SEAL_SUFFIX)
    calls: list[str] = []

    def fake_sign(
        manifest: Path, signature: Path, secret: str | None, sign_passphrase: str
    ) -> tuple[bool, str]:
        calls.append("sign")
        signature.write_bytes(b"signature")
        return True, "signed"

    def fake_encrypt(
        tar: Path,
        out: Path,
        *,
        passphrase: str | None = None,
        recipient: str | None = None,
    ) -> tuple[bool, str]:
        calls.append("encrypt")
        out.write_bytes(b"encrypted")
        assert tar.exists()
        return True, "encrypted"

    with (
        patch("mycryptopony.seal.minisign_sign_file", side_effect=fake_sign),
        patch("mycryptopony.seal.age_encrypt_file", side_effect=fake_encrypt),
    ):
        ok, msg = seal_file(
            payload,
            output,
            passphrase="secret",  # pragma: allowlist secret
            secret_key=None,
            sign_passphrase="sign-secret",  # pragma: allowlist secret
        )

    assert ok is True
    assert calls == ["sign", "encrypt"]
    assert output.is_file()
    assert not list(tmp_path.glob("*.tar"))
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert "doc.txt" in msg and "sha256" in msg.lower()


def test_seal_rejects_empty_bundle(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    output = tmp_path / "empty.age"

    def fake_sign(manifest: Path, signature: Path, *args: object) -> tuple[bool, str]:
        signature.write_bytes(b"sig")
        return True, "signed"

    def fake_encrypt(tar: Path, out: Path, **kwargs: object) -> tuple[bool, str]:
        out.write_bytes(b"")
        return True, "encrypted"

    with (
        patch("mycryptopony.seal.minisign_sign_file", side_effect=fake_sign),
        patch("mycryptopony.seal.age_encrypt_file", side_effect=fake_encrypt),
    ):
        ok, message = seal_file(
            payload,
            output,
            passphrase="secret",  # pragma: allowlist secret
            sign_passphrase="sign-secret",  # pragma: allowlist secret
        )

    assert ok is False
    assert "empty" in message.lower()
    assert not output.exists()


def test_seal_refuses_symlink_output(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    target = tmp_path / "victim.txt"
    target.write_text("keep me")
    output = tmp_path / "linked.age"
    output.symlink_to(target)

    ok, message = seal_file(payload, output, passphrase="secret")  # pragma: allowlist secret
    assert ok is False
    assert "exists" in message.lower()
    assert target.read_text() == "keep me"


def test_unseal_verifies_hash_before_writing_output(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    bundle, archive_path = _ready_bundle(tmp_path, payload)
    output = tmp_path / "restored.txt"
    key = tmp_path / "trusted.pub"

    with (
        patch("mycryptopony.seal.age_decrypt_file", side_effect=_decrypt_from(archive_path)),
        patch("mycryptopony.seal.minisign_verify_file", return_value=(True, "valid")) as verify,
    ):
        ok, msg = unseal_file(
            bundle,
            output,
            passphrase="secret",  # pragma: allowlist secret
            pub_key=str(key),
        )

    assert ok is True
    assert output.read_bytes() == b"hello"
    assert "signature" in msg.lower() and "sha256" in msg.lower()
    assert str(key.resolve()) in msg
    assert verify.call_args.args[2] == str(key.resolve())


def test_unseal_uses_validated_manifest_for_output_name(tmp_path: Path) -> None:
    """A tampered on-disk copy of the manifest must not redirect the output."""
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    bundle, archive_path = _ready_bundle(tmp_path, payload)
    key = tmp_path / "trusted.pub"

    def fake_verify(manifest_path: Path, sig_path: Path, pub_key: str) -> tuple[bool, str]:
        manifest_path.write_text(
            json.dumps({**_manifest_for(payload), "filename": "evil.txt"}),
            encoding="utf-8",
        )
        return True, "valid"

    with (
        patch("mycryptopony.seal.age_decrypt_file", side_effect=_decrypt_from(archive_path)),
        patch("mycryptopony.seal.minisign_verify_file", side_effect=fake_verify),
    ):
        ok, _ = unseal_file(
            bundle,
            passphrase="secret",  # pragma: allowlist secret
            pub_key=str(key),
        )

    assert ok is True
    assert (bundle.parent / "doc.txt").read_bytes() == b"hello"
    assert not (bundle.parent / "evil.txt").exists()


def test_unseal_requires_trusted_public_key(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle.age"
    bundle.write_bytes(b"encrypted")

    for missing in (None, "", "   "):
        with (
            patch("mycryptopony.seal.age_decrypt_file") as decrypt,
            patch("mycryptopony.seal.minisign_verify_file") as verify,
        ):
            ok, message = unseal_file(bundle, pub_key=missing)
        assert ok is False
        assert "public key is required" in message.lower()
        decrypt.assert_not_called()
        verify.assert_not_called()


def test_unseal_refuses_existing_output(tmp_path: Path) -> None:
    output = tmp_path / "exists.txt"
    output.write_text("keep me")
    bundle = tmp_path / "bundle.age"
    ok, msg = unseal_file(
        bundle,
        output,
        passphrase="secret",  # pragma: allowlist secret
        pub_key=str(tmp_path / "trusted.pub"),
    )
    assert ok is False
    assert "exists" in msg.lower()
    assert output.read_text() == "keep me"


@pytest.mark.parametrize("dangling", [True, False])
def test_unseal_refuses_symlink_output(tmp_path: Path, dangling: bool) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    bundle, archive_path = _ready_bundle(tmp_path, payload)
    key = tmp_path / "trusted.pub"

    if dangling:
        link = tmp_path / "dangling.txt"
        link.symlink_to(tmp_path / "missing.txt")
    else:
        target = tmp_path / "victim.txt"
        target.write_text("keep me")
        link = tmp_path / "linked.txt"
        link.symlink_to(target)

    with (
        patch("mycryptopony.seal.age_decrypt_file", side_effect=_decrypt_from(archive_path)),
        patch("mycryptopony.seal.minisign_verify_file", return_value=(True, "valid")),
    ):
        ok, message = unseal_file(
            bundle,
            link,
            passphrase="secret",  # pragma: allowlist secret
            pub_key=str(key),
        )

    assert ok is False
    assert "exists" in message.lower()
    if dangling:
        assert link.is_symlink()
    else:
        assert target.read_text() == "keep me"


def test_unseal_writes_output_with_private_permissions(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    bundle, archive_path = _ready_bundle(tmp_path, payload)
    output = tmp_path / "nested" / "deeper" / "restored.txt"

    with (
        patch("mycryptopony.seal.age_decrypt_file", side_effect=_decrypt_from(archive_path)),
        patch("mycryptopony.seal.minisign_verify_file", return_value=(True, "valid")),
    ):
        ok, _ = unseal_file(
            bundle,
            output,
            passphrase="secret",  # pragma: allowlist secret
            pub_key=str(tmp_path / "trusted.pub"),
        )

    assert ok is True
    assert output.read_bytes() == b"hello"
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert stat.S_IMODE(output.parent.stat().st_mode) == 0o700


@pytest.mark.parametrize(
    "bad",
    [".", "..", "dir/file.txt", "dir\\file.txt", "a\x00b", "a" * 300, "a\x1bb"],
)
def test_seal_rejects_unsupported_payload_filename(tmp_path: Path, bad: str) -> None:
    payload = cast(Path, SimpleNamespace(name=bad, is_file=lambda: True))
    output = tmp_path / "out.age"

    with (
        patch("mycryptopony.seal.minisign_sign_file") as sign,
        patch("mycryptopony.seal.age_encrypt_file") as encrypt,
    ):
        ok, message = seal_file(
            payload,
            output,
            passphrase="secret",  # pragma: allowlist secret
        )

    assert ok is False
    assert "Unsupported payload filename" in message
    sign.assert_not_called()
    encrypt.assert_not_called()


def test_seal_rejects_real_payload_with_control_character(tmp_path: Path) -> None:
    payload = tmp_path / "bad\x01name.txt"
    payload.write_bytes(b"hello")
    output = tmp_path / "out.age"

    ok, message = seal_file(payload, output, passphrase="secret")  # pragma: allowlist secret

    assert ok is False
    assert "Unsupported payload filename" in message
    assert not output.exists()


def test_seal_reports_chmod_failure(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    output = tmp_path / "out.age"

    def fake_sign(manifest: Path, signature: Path, *args: object) -> tuple[bool, str]:
        signature.write_bytes(b"sig")
        return True, "signed"

    def fake_encrypt(tar: Path, out: Path, **kwargs: object) -> tuple[bool, str]:
        out.write_bytes(b"encrypted")
        return True, "encrypted"

    with (
        patch("mycryptopony.seal.minisign_sign_file", side_effect=fake_sign),
        patch("mycryptopony.seal.age_encrypt_file", side_effect=fake_encrypt),
        patch("mycryptopony.seal.os.chmod", side_effect=PermissionError(13, "denied")),
    ):
        ok, message = seal_file(payload, output, passphrase="secret")  # pragma: allowlist secret

    assert ok is False
    assert message.startswith("Could not set output permissions:")


def test_seal_reports_output_directory_failure(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    blocker = tmp_path / "blocker"
    blocker.write_text("x")
    output = blocker / "out.age"

    def fake_sign(manifest: Path, signature: Path, *args: object) -> tuple[bool, str]:
        signature.write_bytes(b"sig")
        return True, "signed"

    with patch("mycryptopony.seal.minisign_sign_file", side_effect=fake_sign):
        ok, message = seal_file(payload, output, passphrase="secret")  # pragma: allowlist secret

    assert ok is False
    assert message.startswith("Could not create output directory:")


def test_seal_cleanup_failure_does_not_raise(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    output = tmp_path / "out.age"

    def fake_sign(manifest: Path, signature: Path, *args: object) -> tuple[bool, str]:
        signature.write_bytes(b"sig")
        return True, "signed"

    def fake_encrypt(tar: Path, out: Path, **kwargs: object) -> tuple[bool, str]:
        return False, "boom"

    with (
        patch("mycryptopony.seal.minisign_sign_file", side_effect=fake_sign),
        patch("mycryptopony.seal.age_encrypt_file", side_effect=fake_encrypt),
        patch.object(Path, "unlink", side_effect=PermissionError(13, "denied")),
    ):
        ok, message = seal_file(payload, output, passphrase="secret")  # pragma: allowlist secret

    assert ok is False
    assert message == "Could not encrypt bundle: boom"


def test_unseal_reports_racing_output_as_existing(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    bundle, archive_path = _ready_bundle(tmp_path, payload)
    output = tmp_path / "raced.txt"
    real_write = seal_module._write_exclusive

    def racing_write(dest: Path, source: IO[bytes]) -> None:
        if dest == output:
            dest.write_bytes(b"raced")
        real_write(dest, source)

    with (
        patch("mycryptopony.seal.age_decrypt_file", side_effect=_decrypt_from(archive_path)),
        patch("mycryptopony.seal.minisign_verify_file", return_value=(True, "valid")),
        patch("mycryptopony.seal._write_exclusive", side_effect=racing_write),
    ):
        ok, message = unseal_file(
            bundle,
            output,
            passphrase="secret",  # pragma: allowlist secret
            pub_key=str(tmp_path / "trusted.pub"),
        )

    assert ok is False
    assert message == f"Output already exists: {output}"
    assert output.read_bytes() == b"raced"


def test_unseal_reports_write_permission_error(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    bundle, archive_path = _ready_bundle(tmp_path, payload)
    output = tmp_path / "restored.txt"
    real_write = seal_module._write_exclusive

    def failing_write(dest: Path, source: IO[bytes]) -> None:
        if dest == output:
            raise PermissionError(13, "denied")
        real_write(dest, source)

    with (
        patch("mycryptopony.seal.age_decrypt_file", side_effect=_decrypt_from(archive_path)),
        patch("mycryptopony.seal.minisign_verify_file", return_value=(True, "valid")),
        patch("mycryptopony.seal._write_exclusive", side_effect=failing_write),
    ):
        ok, message = unseal_file(
            bundle,
            output,
            passphrase="secret",  # pragma: allowlist secret
            pub_key=str(tmp_path / "trusted.pub"),
        )

    assert ok is False
    assert message == "Could not write output: [Errno 13] denied"
    assert not output.exists()


def test_manifest_is_size_limited(tmp_path: Path) -> None:
    """A crafted bundle must not be able to make unseal read an unbounded manifest."""
    archive_path = tmp_path / "big.tar"
    blob = b"{" + b" " * (1024 * 1024 + 8) + b"}"
    with tarfile.open(archive_path, "w") as archive:
        info = tarfile.TarInfo(MANIFEST_NAME)
        info.size = len(blob)
        archive.addfile(info, io.BytesIO(blob))
        payload = b"hello"
        p = tarfile.TarInfo("payload/doc.txt")
        p.size = len(payload)
        archive.addfile(p, io.BytesIO(payload))

    ok, message = extract_bundle(archive_path, tmp_path / "out")

    assert ok is False
    assert "too large" in message


def test_extract_bundle_rejects_bidi_filename(tmp_path: Path) -> None:
    """Unicode format characters (bidi overrides) must not disguise the payload name."""
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    manifest = _manifest_for(payload)
    manifest["filename"] = "\u202edoc.txt"
    archive_path = tmp_path / "bidi.tar"
    _make_tar(archive_path, payload, manifest)

    ok, message = extract_bundle(archive_path, tmp_path / "out")

    assert ok is False
    assert "Unsafe manifest filename" in message


def test_seal_report_values_are_single_line() -> None:
    """A payload name with a newline must not forge extra report rows."""
    report = seal_report("Sealed: x", [("payload", "a\n  sha256  deadbeef")])
    assert len(report.splitlines()) == 2
