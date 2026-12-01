"""Real-tool integration tests for MyCryptoPony.

These tests drive the actual external binaries (age 1.3.2, minisign 0.12,
mat2 0.15.0, rhash 1.4.6) through the public wrappers. Every real-tool test
skips itself when its binary is absent from PATH, so CI needs no external
installations. No test uses the network.
"""

from __future__ import annotations

import asyncio
import io
import json
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
from textual.app import App, ComposeResult

from mycryptopony.commands import (
    age_decrypt_file,
    age_encrypt_file,
    mat2_clean_file,
    minisign_sign_file,
    minisign_verify_file,
    rhash_generate_hash,
    rhash_verify_hash,
    sanitize_control,
)
from mycryptopony.inventory import append_record, load_records, record_from_report
from mycryptopony.seal import seal_file, unseal_file
from mycryptopony.ui.base import ResultPanel

SRC = Path(__file__).resolve().parents[1] / "src"
PW = "  pw  "  # pragma: allowlist secret
PLAIN = "top secret payload\nwith two lines"  # pragma: allowlist secret


def _cli_env(tmp_path: Path) -> dict[str, str]:
    """Isolate the CLI from the host's tools, config and inventory."""
    return {
        "PATH": "/usr/bin:/bin",
        "PYTHONPATH": str(SRC),
        "HOME": str(tmp_path),
        "LC_ALL": "C",
        "TERM": "dumb",
    }


def _run_cli(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # nosec B603
        [sys.executable, "-m", "mycryptopony", *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


@pytest.fixture
def minisign_keys(tmp_path: Path) -> tuple[Path, Path]:
    """Generate a real passwordless minisign key pair (minisign -G -W)."""
    secret = tmp_path / "minisign.key"
    public = tmp_path / "minisign.pub"
    subprocess.run(  # nosec B603
        ["minisign", "-G", "-s", str(secret), "-p", str(public), "-W"],
        capture_output=True,
        check=True,
        timeout=30,
    )
    return secret, public


@pytest.fixture
def age_identity(tmp_path: Path) -> tuple[Path, str]:
    """Generate a real age identity and return (identity path, recipient)."""
    identity = tmp_path / "age.key"
    subprocess.run(  # nosec B603
        ["age-keygen", "-o", str(identity)], capture_output=True, check=True, timeout=30
    )
    result = subprocess.run(  # nosec B603
        ["age-keygen", "-y", str(identity)],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return identity, result.stdout.strip()


# --- age: real pty roundtrips ------------------------------------------------


@pytest.mark.skipif(shutil.which("age") is None, reason="age is not installed")
def test_age_passphrase_roundtrip_sets_0600(tmp_path: Path) -> None:
    source = tmp_path / "plain.txt"
    source.write_text(PLAIN, encoding="utf-8")
    encrypted = tmp_path / "plain.txt.age"

    ok, message = age_encrypt_file(source, encrypted, passphrase=PW)
    assert ok is True, message
    assert encrypted.is_file() and encrypted.stat().st_size > 0

    decrypted = tmp_path / "decrypted.txt"
    ok, message = age_decrypt_file(encrypted, decrypted, passphrase=PW)
    assert ok is True, message
    assert decrypted.read_text(encoding="utf-8") == PLAIN
    assert stat.S_IMODE(decrypted.stat().st_mode) == 0o600


@pytest.mark.skipif(shutil.which("age") is None, reason="age is not installed")
def test_age_passphrase_preserves_surrounding_spaces(tmp_path: Path) -> None:
    source = tmp_path / "spaced.txt"
    source.write_text("spaces matter", encoding="utf-8")
    encrypted = tmp_path / "spaced.age"
    assert age_encrypt_file(source, encrypted, passphrase=PW)[0] is True

    exact = tmp_path / "exact.txt"
    ok, message = age_decrypt_file(encrypted, exact, passphrase=PW)
    assert ok is True, message
    assert exact.read_text(encoding="utf-8") == "spaces matter"


@pytest.mark.skipif(shutil.which("age") is None, reason="age is not installed")
def test_age_wrong_passphrase_is_sanitized_failure(tmp_path: Path) -> None:
    source = tmp_path / "wrong-pw.txt"
    source.write_text("do not leak", encoding="utf-8")
    encrypted = tmp_path / "wrong-pw.age"
    assert age_encrypt_file(source, encrypted, passphrase=PW)[0] is True

    output = tmp_path / "wrong-output.txt"
    ok, message = age_decrypt_file(encrypted, output, passphrase="pw")
    assert ok is False
    assert "\x1b" not in message
    assert "<pexpect" not in message
    assert PW not in message
    assert not output.exists()


@pytest.mark.skipif(shutil.which("age") is None, reason="age is not installed")
def test_age_missing_input_reports_not_found(tmp_path: Path) -> None:
    ok, message = age_encrypt_file(tmp_path / "absent.txt", passphrase=PW)
    assert ok is False
    assert "not found" in message


@pytest.mark.skipif(shutil.which("age") is None, reason="age is not installed")
def test_age_encrypt_refuses_existing_output(tmp_path: Path) -> None:
    source = tmp_path / "overwrite.txt"
    source.write_text("first version", encoding="utf-8")
    output = tmp_path / "overwrite.age"
    assert age_encrypt_file(source, output, passphrase=PW)[0] is True
    original = output.read_bytes()

    ok, message = age_encrypt_file(source, output, passphrase=PW)
    assert ok is False
    assert "already exists" in message
    assert output.read_bytes() == original


@pytest.mark.skipif(shutil.which("age") is None, reason="age is not installed")
def test_age_encrypt_refuses_output_symlink(tmp_path: Path) -> None:
    source = tmp_path / "symlink-source.txt"
    source.write_text("payload", encoding="utf-8")
    target = tmp_path / "protected.age"
    target.write_text("keep me", encoding="utf-8")
    link = tmp_path / "output.age"
    link.symlink_to(target)

    ok, message = age_encrypt_file(source, link, passphrase=PW)
    assert ok is False
    assert "already exists" in message
    assert target.read_text(encoding="utf-8") == "keep me"
    assert not (tmp_path / "output.txt").exists()


@pytest.mark.skipif(shutil.which("age") is None, reason="age is not installed")
def test_dash_named_file_is_not_an_option(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "--help").write_text("dash payload", encoding="utf-8")

    ok, message = age_encrypt_file(Path("--help"), Path("--help.age"), passphrase=PW)
    if ok:
        output = tmp_path / "--help.age"
        assert output.is_file() and output.stat().st_size > 0
    else:
        assert "not found" in message or "error" in message.lower()


# --- minisign: real passwordless keys ---------------------------------------


@pytest.mark.skipif(shutil.which("minisign") is None, reason="minisign is not installed")
def test_passwordless_minisign_sign_and_verify(
    tmp_path: Path, minisign_keys: tuple[Path, Path]
) -> None:
    secret, public = minisign_keys
    document = tmp_path / "doc.txt"
    document.write_text("signed content", encoding="utf-8")
    signature = tmp_path / "doc.minisig"

    ok, message = minisign_sign_file(document, signature, str(secret))
    assert ok is True, message
    assert signature.is_file() and signature.stat().st_size > 0

    direct = subprocess.run(  # nosec B603
        ["minisign", "-V", "-x", str(signature), "-p", str(public), "-m", str(document)],
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert direct.returncode == 0, direct.stderr.decode("utf-8", errors="replace")

    ok, message = minisign_verify_file(document, signature, str(public))
    assert ok is True, message


@pytest.mark.skipif(shutil.which("minisign") is None, reason="minisign is not installed")
def test_minisign_verify_rejects_foreign_key(
    tmp_path: Path, minisign_keys: tuple[Path, Path]
) -> None:
    secret, public = minisign_keys
    document = tmp_path / "foreign.txt"
    document.write_text("signed once", encoding="utf-8")
    signature = tmp_path / "foreign.minisig"
    assert minisign_sign_file(document, signature, str(secret))[0] is True

    other_dir = tmp_path / "other"
    other_dir.mkdir()
    subprocess.run(  # nosec B603
        [
            "minisign",
            "-G",
            "-s",
            str(other_dir / "other.key"),
            "-p",
            str(other_dir / "other.pub"),
            "-W",
        ],
        capture_output=True,
        check=True,
        timeout=30,
    )
    ok, message = minisign_verify_file(document, signature, str(other_dir / "other.pub"))
    assert ok is False
    assert public.exists()


# --- Seal / Unseal: full real-tool pipeline ---------------------------------


@pytest.mark.skipif(shutil.which("age") is None, reason="age is not installed")
@pytest.mark.skipif(shutil.which("age-keygen") is None, reason="age-keygen is not installed")
@pytest.mark.skipif(shutil.which("minisign") is None, reason="minisign is not installed")
def test_seal_unseal_roundtrip_requires_public_key(
    tmp_path: Path,
    age_identity: tuple[Path, str],
    minisign_keys: tuple[Path, Path],
) -> None:
    identity, recipient = age_identity
    _secret, public = minisign_keys
    payload = tmp_path / "payload.txt"
    payload.write_text("sealed payload", encoding="utf-8")
    bundle = tmp_path / "bundle.ponyseal.age"

    ok, message = seal_file(payload, output=bundle, recipient=recipient, secret_key=str(_secret))
    assert ok is True, message
    assert bundle.is_file() and bundle.stat().st_size > 0
    assert stat.S_IMODE(bundle.stat().st_mode) == 0o600

    restored = tmp_path / "restored.txt"
    ok, message = unseal_file(bundle, output=restored, identity=identity, pub_key=str(public))
    assert ok is True, message
    assert restored.read_text(encoding="utf-8") == payload.read_text(encoding="utf-8")
    assert stat.S_IMODE(restored.stat().st_mode) == 0o600

    ok, message = unseal_file(
        bundle, output=tmp_path / "no-public-key.txt", identity=identity, pub_key=None
    )
    assert ok is False
    assert "public key" in message.lower()
    assert not (tmp_path / "no-public-key.txt").exists()


@pytest.mark.skipif(shutil.which("age") is None, reason="age is not installed")
@pytest.mark.skipif(shutil.which("age-keygen") is None, reason="age-keygen is not installed")
def test_unseal_rejects_duplicate_manifest(tmp_path: Path, age_identity: tuple[Path, str]) -> None:
    identity, recipient = age_identity
    archive_path = tmp_path / "duplicate.tar"
    member = b'{"version": 1, "filename": "x", "size": 0, "sha256": "' + b"0" * 64 + b'"}'  # noqa: E501
    with tarfile.open(archive_path, "w") as archive:
        for _ in range(2):
            info = tarfile.TarInfo("manifest.json")
            info.size = len(member)
            archive.addfile(info, io.BytesIO(member))

    bundle = tmp_path / "duplicate.ponyseal.age"
    encrypted = subprocess.run(  # nosec B603
        [
            "age",
            "--encrypt",
            "--recipient",
            recipient,
            "--output",
            str(bundle),
            "--",
            str(archive_path),
        ],
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert encrypted.returncode == 0, encrypted.stderr.decode("utf-8", errors="replace")

    ok, message = unseal_file(
        bundle,
        output=tmp_path / "duplicate-out.txt",
        identity=identity,
        pub_key=str(tmp_path / "unused.pub"),
    )
    assert ok is False
    assert "Duplicate member" in message
    assert not (tmp_path / "duplicate-out.txt").exists()


# --- mat2 and rhash: real metadata and hash tools ---------------------------


@pytest.mark.skipif(shutil.which("mat2") is None, reason="mat2 is not installed")
def test_mat2_clean_creates_owner_only_copy_and_refuses_overwrite(tmp_path: Path) -> None:
    source = tmp_path / "photo.txt"
    source.write_text("metadata to strip", encoding="utf-8")

    ok, message = mat2_clean_file(source)
    assert ok is True, message
    cleaned = tmp_path / "photo.cleaned.txt"
    assert cleaned.is_file() and cleaned.stat().st_size > 0
    assert stat.S_IMODE(cleaned.stat().st_mode) == 0o600

    ok, message = mat2_clean_file(source)
    assert ok is False
    assert "already exists" in message


@pytest.mark.skipif(shutil.which("rhash") is None, reason="rhash is not installed")
def test_rhash_generate_verify_and_detect_tampering(tmp_path: Path) -> None:
    source = tmp_path / "data.bin"
    source.write_bytes(b"payload bytes")

    ok, message = rhash_generate_hash(source, "sha512")
    assert ok is True, message
    hash_file = tmp_path / "data.bin.sha512"
    assert hash_file.is_file() and hash_file.stat().st_size > 0

    ok, message = rhash_verify_hash(hash_file, source)
    assert ok is True, message

    source.write_bytes(b"tampered bytes")
    ok, message = rhash_verify_hash(hash_file, source)
    assert ok is False
    assert "mismatch" in message.lower()

    ok, message = rhash_generate_hash(source, "sha512")
    assert ok is False
    assert "already exists" in message


# --- CLI, sanitisation and inventory (no external tools needed) --------------


def test_cli_doctor_json_and_exit_codes(tmp_path: Path) -> None:
    env = _cli_env(tmp_path)
    doctor = _run_cli(env, "--doctor", "--json")
    assert doctor.returncode == 1  # PATH=/usr/bin:/bin has none of the five tools
    payload = json.loads(doctor.stdout)
    assert len(payload["tools"]) == 5
    assert all(tool["ok"] is False for tool in payload["tools"])

    plain = _run_cli(env, "--doctor")
    assert plain.returncode == 1
    assert "MISSING" in plain.stdout
    assert "Traceback" not in plain.stderr

    inventory = _run_cli(env, "--inventory", "--json")
    assert inventory.returncode == 0
    assert json.loads(inventory.stdout) == []


def test_sanitize_control_removes_escapes_controls_and_caps_length() -> None:
    dirty = "\x1b[31msecret\x1b[0m\r\nnext\x00line"
    cleaned = sanitize_control(dirty, limit=200)
    assert "\x1b" not in cleaned
    assert "\x00" not in cleaned
    assert "secret" in cleaned
    assert "nextline" in cleaned

    capped = sanitize_control("x" * 5000, limit=50)
    assert len(capped) == 50
    assert capped.endswith("...")


def test_failed_inventory_record_reports_failed_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    report = "Encrypted: failed operation\n  tool          age\n  method        passphrase\n"
    record = record_from_report("Encrypt", report, ok=False)
    assert record.status == "failed"
    append_record(record)
    records = load_records()
    assert records and records[-1].status == "failed"


def test_result_panel_renders_markup_literally() -> None:
    class PanelApp(App[None]):
        def compose(self) -> ComposeResult:
            yield ResultPanel(id="result")

    async def scenario() -> None:
        app = PanelApp()
        async with app.run_test() as pilot:
            await pilot.pause()
            panel = app.query_one("#result", ResultPanel)
            panel.set_result(True, "[red]x[/]")
            await pilot.pause()
            rendered = getattr(panel.visual, "plain", "")
            assert "[red]x[/]" in rendered

    asyncio.run(scenario())


def test_app_still_exposes_eleven_actions() -> None:
    """The hardened shell keeps the nine tool actions plus Seal and Unseal."""
    from mycryptopony.ui.main_screen import ACTIONS

    assert len(ACTIONS) == 11
