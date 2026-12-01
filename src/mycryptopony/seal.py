"""Seal/Unseal: sign, hash, bundle and encrypt in one atomic workflow.

The bundle is a standard uncompressed tar encrypted with age. It contains the
payload, a JSON manifest with its SHA-256 and a detached minisign signature of
that manifest. No custom cryptography is implemented here.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from mycryptopony.commands import (
    age_decrypt_file,
    age_encrypt_file,
    minisign_sign_file,
    minisign_verify_file,
)

SEAL_SUFFIX = ".ponyseal.age"
MANIFEST_NAME = "manifest.json"
SIGNATURE_NAME = "manifest.json.minisig"


def _report(headline: str, rows: list[tuple[str, str]]) -> str:
    return "\n".join([headline, *(f"  {key:<13} {value}" for key, value in rows)])


def build_manifest(payload: Path, shelf_life_years: int) -> dict[str, object]:
    """Describe the payload with a SHA-256 digest and a retention hint."""
    data = payload.read_bytes()
    return {
        "version": 1,
        "filename": payload.name,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "shelf_life_years": shelf_life_years,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def verify_payload(payload: Path, manifest: dict[str, object]) -> bool:
    """Check both the digest and the recorded size of an extracted payload."""
    try:
        data = payload.read_bytes()
    except OSError:
        return False
    return hashlib.sha256(data).hexdigest() == manifest.get("sha256") and len(data) == manifest.get(
        "size"
    )


def extract_bundle(archive_path: Path, dest: Path) -> tuple[bool, str]:
    """Unpack only the three known members, rejecting any other tar entry."""
    try:
        with tarfile.open(archive_path, "r:") as archive:
            members = archive.getmembers()
            manifest_member = next((m for m in members if m.name == MANIFEST_NAME), None)
            if manifest_member is None:
                return False, "Bundle has no manifest.json"
            raw = archive.extractfile(manifest_member)
            if raw is None:
                return False, "Could not read bundle manifest"
            manifest = json.loads(raw.read().decode("utf-8"))
            filename = manifest.get("filename")
            if not isinstance(filename, str) or "/" in filename or "\\" in filename:
                return False, "Unsafe manifest filename"
            allowed = {MANIFEST_NAME, SIGNATURE_NAME, f"payload/{filename}"}
            for member in members:
                if not member.isfile() or member.name not in allowed:
                    return False, f"Unsafe member name in bundle: {member.name}"
            dest.mkdir(parents=True, exist_ok=True)
            for member in members:
                source = archive.extractfile(member)
                if source is None:
                    return False, f"Could not read {member.name}"
                target = dest / member.name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source.read())
    except (tarfile.TarError, OSError, ValueError, UnicodeError) as exc:
        return False, f"Could not unpack bundle: {exc}"
    return True, "Bundle unpacked"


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
    if output is None:
        output = payload.with_suffix(payload.suffix + SEAL_SUFFIX)
    if output.exists():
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

        ok, message = age_encrypt_file(tar_path, output, passphrase=passphrase, recipient=recipient)
        if not ok:
            output.unlink(missing_ok=True)
            return False, f"Could not encrypt bundle: {message}"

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
    if output is not None and output.exists():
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
        ok, message = extract_bundle(tar_path, unpacked)
        if not ok:
            return False, message

        manifest_path = unpacked / MANIFEST_NAME
        sig_path = unpacked / SIGNATURE_NAME
        ok, message = minisign_verify_file(manifest_path, sig_path, pub_key)
        if not ok:
            return False, f"Signature verification failed: {message}"

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        filename = str(manifest.get("filename", ""))
        payload_path = unpacked / "payload" / filename
        if not verify_payload(payload_path, manifest):
            return False, "SHA-256 mismatch: bundle payload was modified"

        if output is None:
            output = bundle.parent / filename
        if output.exists():
            return False, f"Output already exists: {output}"
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(payload_path, output)

    return True, _report(
        f"Unsealed: {output}",
        [
            ("tool", "age + minisign"),
            ("bundle", str(bundle)),
            ("payload", str(output)),
            ("sha256", str(manifest.get("sha256"))),
            ("signature", "valid"),
            ("checks", "signature + SHA-256 verified before writing"),
        ],
    )
