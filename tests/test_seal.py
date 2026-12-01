"""Tests for the Seal/Unseal bundle workflow."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path
from unittest.mock import patch

from mycryptopony.seal import (
    MANIFEST_NAME,
    SEAL_SUFFIX,
    build_manifest,
    extract_bundle,
    seal_file,
    unseal_file,
    verify_payload,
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


def _make_tar(path: Path, payload: Path, manifest: dict[str, object], sig: bytes = b"sig") -> None:
    with tarfile.open(path, "w") as archive:
        for name, content in (
            (f"payload/{payload.name}", payload.read_bytes()),
            ("manifest.json", json.dumps(manifest).encode()),
            ("manifest.json.minisig", sig),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))


def test_build_manifest_hashes_payload(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    manifest = build_manifest(payload, 7)
    assert manifest["version"] == 1
    assert manifest["size"] == 5
    assert manifest["sha256"] == hashlib.sha256(b"hello").hexdigest()
    assert manifest["shelf_life_years"] == 7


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
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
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
    assert "doc.txt" in msg and "sha256" in msg.lower()


def test_unseal_verifies_hash_before_writing_output(tmp_path: Path) -> None:
    payload = tmp_path / "doc.txt"
    payload.write_bytes(b"hello")
    manifest = _manifest_for(payload)
    archive_path = tmp_path / "bundle.tar"
    _make_tar(archive_path, payload, manifest)
    bundle = tmp_path / "doc.ponyseal.age"
    bundle.write_bytes(b"encrypted")
    output = tmp_path / "restored.txt"

    with (
        patch("mycryptopony.seal.age_decrypt_file", return_value=(True, "decrypted")),
        patch("mycryptopony.seal.minisign_verify_file", return_value=(True, "valid")),
        patch("mycryptopony.seal.age_decrypt_file") as dec,
    ):

        def fake_decrypt(src: Path, dest: Path, **kwargs: object) -> tuple[bool, str]:
            assert src == bundle
            dest.write_bytes(archive_path.read_bytes())
            return True, "decrypted"

        dec.side_effect = fake_decrypt
        ok, msg = unseal_file(bundle, output, passphrase="secret")  # pragma: allowlist secret

    assert ok is True
    assert output.read_bytes() == b"hello"
    assert "signature" in msg.lower() and "sha256" in msg.lower()


def test_unseal_refuses_existing_output(tmp_path: Path) -> None:
    output = tmp_path / "exists.txt"
    output.write_text("keep me")
    bundle = tmp_path / "bundle.age"
    ok, msg = unseal_file(
        bundle,
        output,
        passphrase="secret",  # pragma: allowlist secret
    )
    assert ok is False
    assert "exists" in msg.lower()
    assert output.read_text() == "keep me"
