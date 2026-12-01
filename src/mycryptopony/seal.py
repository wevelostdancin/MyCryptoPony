"""Seal/Unseal: sign, hash, bundle and encrypt in one atomic workflow.

The bundle is a standard uncompressed tar encrypted with age. It contains the
payload, a JSON manifest with its SHA-256 and a detached minisign signature of
that manifest. No custom cryptography is implemented here.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tarfile
import tempfile
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, cast

from mycryptopony.commands import (
    age_decrypt_file,
    age_encrypt_file,
    minisign_sign_file,
    minisign_verify_file,
    sanitize_control,
)

SEAL_SUFFIX = ".ponyseal.age"
MANIFEST_NAME = "manifest.json"
SIGNATURE_NAME = "manifest.json.minisig"
_CHUNK_SIZE = 64 * 1024
_HEX64_RE = re.compile(r"[0-9a-fA-F]{64}\Z")
_FILE_MODE = 0o600
_DIR_MODE = 0o700
_MAX_MANIFEST_BYTES = 1024 * 1024


def _report(headline: str, rows: list[tuple[str, str]]) -> str:
    def one_line(text: str) -> str:
        return sanitize_control(text).replace("\n", "\\n")

    return "\n".join(
        [one_line(headline), *(f"  {key:<13} {one_line(value)}" for key, value in rows)]
    )


def _hash_and_size(path: Path) -> tuple[str, int]:
    """Hash a file in bounded chunks; never load a payload fully into memory."""
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as source:
        while chunk := source.read(_CHUNK_SIZE):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def build_manifest(payload: Path, shelf_life_years: int) -> dict[str, object]:
    """Describe the payload with a SHA-256 digest and a retention hint."""
    digest, size = _hash_and_size(payload)
    return {
        "version": 1,
        "filename": payload.name,
        "size": size,
        "sha256": digest,
        "shelf_life_years": shelf_life_years,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def verify_payload(payload: Path, manifest: dict[str, object]) -> bool:
    """Check both the digest and the recorded size of an extracted payload."""
    try:
        digest, size = _hash_and_size(payload)
    except OSError:
        return False
    return digest == manifest.get("sha256") and size == manifest.get("size")


def _valid_filename(value: object) -> bool:
    """A manifest filename must be a single, plain, printable path component."""
    if not isinstance(value, str) or not value or len(value) > 255:
        return False
    if "/" in value or "\\" in value or value in (".", "..") or value.strip() != value:
        return False
    return not any(unicodedata.category(char) in ("Cc", "Cf") for char in value)


def _validate_manifest(value: object) -> tuple[dict[str, object] | None, str]:
    """Validate the parsed manifest before it is trusted for allowlisting."""
    if not isinstance(value, dict):
        return None, "Manifest is not a JSON object"
    version = value.get("version")
    if type(version) is not int or version != 1:
        return None, f"Unsupported manifest version: {version!r}"
    if not _valid_filename(value.get("filename")):
        return None, "Unsafe manifest filename"
    size = value.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        return None, "Invalid manifest size"
    digest = value.get("sha256")
    if not isinstance(digest, str) or _HEX64_RE.fullmatch(digest) is None:
        return None, "Invalid manifest sha256"
    return value, ""


def _write_exclusive(dest: Path, source: IO[bytes]) -> None:
    """Create dest with 0600 via O_EXCL|O_NOFOLLOW; refuse any existing path."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(dest, flags, _FILE_MODE)
    try:
        with os.fdopen(fd, "wb") as target:
            # fchmod the descriptor: no path-based TOCTOU after creation.
            os.fchmod(target.fileno(), _FILE_MODE)
            while chunk := source.read(_CHUNK_SIZE):
                target.write(chunk)
    except BaseException:
        dest.unlink(missing_ok=True)
        raise


def _unlink_quietly(path: Path) -> None:
    """Best-effort cleanup must never mask the original failure message."""
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _extract_bundle(archive_path: Path, dest: Path) -> tuple[bool, str, dict[str, object] | None]:
    """Validate the tar and return the single parsed manifest alongside the unpacked files."""
    manifest: dict[str, object] | None = None
    try:
        with tarfile.open(archive_path, "r:") as archive:
            members = archive.getmembers()
            seen: set[str] = set()
            for member in members:
                if member.name in seen:
                    return False, f"Duplicate member in bundle: {member.name}", None
                seen.add(member.name)

            manifest_member = next((m for m in members if m.name == MANIFEST_NAME), None)
            if manifest_member is None:
                return False, f"Bundle has no {MANIFEST_NAME}", None
            raw = archive.extractfile(manifest_member)
            if raw is None:
                return False, "Could not read bundle manifest", None
            blob = raw.read(_MAX_MANIFEST_BYTES + 1)
            if len(blob) > _MAX_MANIFEST_BYTES:
                return False, "Bundle manifest is too large", None
            manifest, error = _validate_manifest(json.loads(blob.decode("utf-8")))
            if manifest is None:
                return False, error, None

            filename = str(manifest["filename"])
            payload_name = f"payload/{filename}"
            allowed = {MANIFEST_NAME, SIGNATURE_NAME, payload_name}
            declared_size = cast(int, manifest["size"])
            for member in members:
                if not member.isfile() or member.name not in allowed:
                    return False, f"Unsafe member name in bundle: {member.name}", None
                if member.name == payload_name and member.size > declared_size:
                    return False, "Payload exceeds manifest size", None
            if payload_name not in seen:
                return False, f"Bundle has no {payload_name}", None

            dest.mkdir(parents=True, exist_ok=True, mode=_DIR_MODE)
            for member in members:
                source = archive.extractfile(member)
                if source is None:
                    return False, f"Could not read {member.name}", None
                target = dest / member.name
                target.parent.mkdir(parents=True, exist_ok=True, mode=_DIR_MODE)
                _write_exclusive(target, source)
    except (tarfile.TarError, OSError, ValueError, UnicodeError) as exc:
        return False, f"Could not unpack bundle: {exc}", None
    return True, "Bundle unpacked", manifest


def extract_bundle(archive_path: Path, dest: Path) -> tuple[bool, str]:
    """Unpack only the three known members, rejecting any other tar entry."""
    ok, message, _ = _extract_bundle(archive_path, dest)
    return ok, message


def seal_file(
    payload: Path,
    output: Path | None = None,
    *,
    passphrase: str | None = None,
    recipient: str | None = None,
    secret_key: str | None = None,
    sign_passphrase: str = "",
    shelf_life_years: int = 5,
) -> tuple[bool, str]:
    """Hash and sign the payload, pack it, then encrypt the bundle with age."""
    if not payload.is_file():
        return False, f"Payload not found: {payload}"
    if not _valid_filename(payload.name):
        return False, f"Unsupported payload filename: {payload.name!r}"
    if output is None:
        output = payload.with_suffix(payload.suffix + SEAL_SUFFIX)
    if output.exists() or output.is_symlink():
        return False, f"Output already exists: {output}"

    manifest = build_manifest(payload, shelf_life_years)
    with tempfile.TemporaryDirectory(prefix="mycryptopony-seal-") as work:
        tmp = Path(work)
        manifest_path = tmp / MANIFEST_NAME
        sig_path = tmp / SIGNATURE_NAME
        tar_path = tmp / "bundle.tar"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        ok, message = minisign_sign_file(manifest_path, sig_path, secret_key, sign_passphrase)
        if not ok:
            return False, f"Could not sign manifest: {message}"

        with tarfile.open(tar_path, "w") as archive:
            archive.add(manifest_path, arcname=MANIFEST_NAME)
            archive.add(sig_path, arcname=SIGNATURE_NAME)
            archive.add(payload, arcname=f"payload/{payload.name}")

        try:
            output.parent.mkdir(parents=True, exist_ok=True, mode=_DIR_MODE)
        except OSError as exc:
            return False, f"Could not create output directory: {exc}"

        ok, message = age_encrypt_file(tar_path, output, passphrase=passphrase, recipient=recipient)
        if not ok:
            _unlink_quietly(output)
            return False, f"Could not encrypt bundle: {message}"

        try:
            complete = output.is_file() and output.stat().st_size > 0
        except OSError:
            complete = False
        if not complete:
            _unlink_quietly(output)
            return False, f"Sealed bundle is missing or empty: {output}"
        try:
            os.chmod(output, _FILE_MODE)
        except OSError as exc:
            return False, f"Could not set output permissions: {exc}"

    return True, _report(
        f"Sealed: {output}",
        [
            ("tool", "age + minisign"),
            ("payload", f"{payload} - {manifest['size']} bytes"),
            ("bundle", str(output)),
            ("sha256", str(manifest["sha256"])),
            ("signature", "minisign detached signature included"),
            ("shelf life", f"{shelf_life_years} years"),
        ],
    )


def unseal_file(
    bundle: Path,
    output: Path | None = None,
    *,
    passphrase: str | None = None,
    identity: Path | None = None,
    pub_key: str | None = None,
) -> tuple[bool, str]:
    """Decrypt, verify the signature and digest, then write the payload."""
    if not pub_key or not pub_key.strip():
        return False, (
            "A trusted public key is required to unseal; no implicit ~/.minisign fallback is used"
        )
    resolved_key = str(Path(pub_key).expanduser().resolve())
    if output is not None and (output.exists() or output.is_symlink()):
        return False, f"Output already exists: {output}"
    if not bundle.is_file():
        return False, f"Bundle not found: {bundle}"

    with tempfile.TemporaryDirectory(prefix="mycryptopony-unseal-") as work:
        tmp = Path(work)
        tar_path = tmp / "bundle.tar"
        ok, message = age_decrypt_file(bundle, tar_path, passphrase=passphrase, identity=identity)
        if not ok:
            return False, f"Could not decrypt bundle: {message}"

        unpacked = tmp / "unpacked"
        ok, message, manifest = _extract_bundle(tar_path, unpacked)
        if not ok or manifest is None:
            return False, message

        manifest_path = unpacked / MANIFEST_NAME
        sig_path = unpacked / SIGNATURE_NAME
        ok, message = minisign_verify_file(manifest_path, sig_path, resolved_key)
        if not ok:
            return False, f"Signature verification failed: {message}"

        # The single validated manifest — never a second copy read from disk —
        # decides both the allowlist and the output name.
        filename = str(manifest["filename"])
        payload_path = unpacked / "payload" / filename
        if not verify_payload(payload_path, manifest):
            return False, "SHA-256 mismatch: bundle payload was modified"

        if output is None:
            output = bundle.parent / filename
        if output.exists() or output.is_symlink():
            return False, f"Output already exists: {output}"
        try:
            output.parent.mkdir(parents=True, exist_ok=True, mode=_DIR_MODE)
            with payload_path.open("rb") as source:
                _write_exclusive(output, source)
        except FileExistsError:
            # The output appeared after the pre-flight check (race or symlink).
            return False, f"Output already exists: {output}"
        except OSError as exc:
            return False, f"Could not write output: {exc}"

    return True, _report(
        f"Unsealed: {output}",
        [
            ("tool", "age + minisign"),
            ("bundle", str(bundle)),
            ("payload", str(output)),
            ("sha256", str(manifest["sha256"])),
            ("public key", resolved_key),
            ("signature", "valid"),
            ("checks", "signature + SHA-256 verified before writing"),
        ],
    )
