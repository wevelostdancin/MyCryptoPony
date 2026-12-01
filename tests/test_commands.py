"""Unit tests for MyCryptoPony command wrappers.

No external tools (age, minisign, etc.) are required: subprocess and
pexpect calls are mocked.
"""

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pexpect
import pytest

from mycryptopony.commands import (
    TOOLS,
    _extract_hex_digest,
    _get_algorithm_from_extension,
    _report,
    _run_interactive,
    age_decrypt_file,
    age_encrypt_file,
    check_tools,
    croc_receive,
    croc_send,
    mat2_clean_file,
    minisign_sign_file,
    minisign_verify_file,
    rhash_generate_hash,
    rhash_verify_hash,
    run_cmd,
)


def _existing(tmp_path: Path, name: str, data: bytes = b"x") -> Path:
    """Create a real input file so the wrappers' pre-flight checks pass."""
    path = tmp_path / name
    path.write_bytes(data)
    return path


# ---------------------------------------------------------------------------
# Helper function tests (pure logic, no mocks needed)
# ---------------------------------------------------------------------------
class TestExtractHexDigest:
    def test_extracts_sha512_from_rhash_output(self) -> None:
        text = "SHA512  file.txt\n" + "a" * 128 + "  file.txt\n"
        assert _extract_hex_digest(text) == "a" * 128

    def test_extracts_blake3_from_hash_file(self) -> None:
        text = "b" * 64 + "  document.pdf\n"
        assert _extract_hex_digest(text) == "b" * 64

    def test_skips_comments(self) -> None:
        text = "; comment\n# another\n" + "c" * 64 + "  file\n"
        assert _extract_hex_digest(text) == "c" * 64

    def test_returns_none_for_no_hex(self) -> None:
        assert _extract_hex_digest("no hex here\njust text\n") is None

    def test_returns_none_for_short_hex(self) -> None:
        assert _extract_hex_digest("abcdef1234567890  file.txt\n") is None


class TestGetAlgorithmFromExtension:
    def test_sha512(self) -> None:
        assert _get_algorithm_from_extension(Path("file.sha512")) == "sha512"

    def test_blake3(self) -> None:
        assert _get_algorithm_from_extension(Path("file.blake3")) == "blake3"

    def test_unsupported(self) -> None:
        assert _get_algorithm_from_extension(Path("file.md5")) is None

    def test_case_insensitive(self) -> None:
        assert _get_algorithm_from_extension(Path("file.SHA512")) == "sha512"


# ---------------------------------------------------------------------------
# check_tools tests
# ---------------------------------------------------------------------------
class TestCheckTools:
    @patch("mycryptopony.commands.shutil.which")
    def test_reports_paths_and_hints(self, mock_which: MagicMock) -> None:
        mock_which.side_effect = lambda name: "/usr/bin/age" if name == "age" else None

        statuses = check_tools()

        assert [status.name for status in statuses] == list(TOOLS)
        assert statuses[0].path == "/usr/bin/age"
        assert statuses[1].path is None
        assert all("brew install" in status.hint for status in statuses)


# ---------------------------------------------------------------------------
# run_cmd tests
# ---------------------------------------------------------------------------
class TestRunCmd:
    @patch("mycryptopony.commands.subprocess.run")
    def test_success(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0, stdout=b"hello\n", stderr=b"")
        code, out, err = run_cmd(["echo", "hello"])
        assert code == 0
        assert out == "hello\n"
        assert err == ""

    @patch("mycryptopony.commands.subprocess.run")
    def test_nonzero_exit(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=1, stdout=b"", stderr=b"error msg\n")
        code, out, err = run_cmd(["false"])
        assert code == 1
        assert "error msg" in err

    @patch("mycryptopony.commands.subprocess.run", side_effect=FileNotFoundError)
    def test_command_not_found(self, mock_run: MagicMock) -> None:
        code, out, err = run_cmd(["nonexistent_cmd"])
        assert code == 1
        assert "Command not found" in err

    @patch("mycryptopony.commands.subprocess.run", side_effect=PermissionError(13, "denied"))
    def test_os_error_is_structured(self, mock_run: MagicMock) -> None:
        """Regression: generic OSError must not escape run_cmd."""
        code, out, err = run_cmd(["protected_cmd"])
        assert code == 1
        assert out == ""
        assert "protected_cmd" in err
        assert "denied" in err

    @patch("mycryptopony.commands.subprocess.run")
    def test_timeout_uses_given_timeout(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = subprocess.TimeoutExpired(cmd=["slow"], timeout=7)
        code, _, err = run_cmd(["slow"], timeout=7)
        assert code == 1
        assert "7 seconds" in err
        assert mock_run.call_args.kwargs["timeout"] == 7


# ---------------------------------------------------------------------------
# age_encrypt_file tests
# ---------------------------------------------------------------------------
class TestAgeEncryptFile:
    @patch("mycryptopony.commands.pexpect.spawn")
    def test_passphrase_success(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "test.txt")
        mock_child = MagicMock()
        mock_child.exitstatus = 0
        mock_child.signalstatus = None
        mock_child.before = b""
        mock_spawn.return_value = mock_child
        mock_child.wait.side_effect = lambda: Path(f"{source}.age").write_bytes(b"cipher")

        ok, msg = age_encrypt_file(source, passphrase="secret123")
        assert ok is True
        assert "Encrypted" in msg
        assert mock_child.sendline.call_count == 2  # Enter + Confirm
        mock_child.close.assert_called_once()

    @patch("mycryptopony.commands.run_cmd")
    def test_recipient_success(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "test.txt")

        def encrypt(_cmd: list[str], **_kwargs: object) -> tuple[int, str, str]:
            Path(f"{source}.age").write_bytes(b"cipher")
            return 0, "", ""

        mock_run_cmd.side_effect = encrypt
        ok, msg = age_encrypt_file(source, recipient="age1abc...")
        assert ok is True
        assert "Encrypted" in msg

    def test_no_passphrase_no_recipient(self, tmp_path: Path) -> None:
        ok, msg = age_encrypt_file(_existing(tmp_path, "test.txt"))
        assert ok is False
        assert "Neither passphrase nor recipient" in msg

    @patch(
        "mycryptopony.commands.pexpect.spawn",
        side_effect=pexpect.ExceptionPexpect(
            "The command was not found or was not executable: age"
        ),
    )
    def test_age_not_found(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        """Regression: pexpect signals a missing binary with ExceptionPexpect."""
        ok, msg = age_encrypt_file(_existing(tmp_path, "test.txt"), passphrase="secret")
        assert ok is False
        assert "age not found" in msg
        assert "brew install age" in msg

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_child_closed_on_interaction_error(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        mock_child = MagicMock()
        mock_child.expect.side_effect = pexpect.ExceptionPexpect("prompt not seen")
        mock_spawn.return_value = mock_child

        ok, msg = age_encrypt_file(_existing(tmp_path, "test.txt"), passphrase="secret")
        assert ok is False
        assert "Interaction error with age" in msg
        mock_child.close.assert_called_once()


# ---------------------------------------------------------------------------
# age_decrypt_file tests
# ---------------------------------------------------------------------------
class TestAgeDecryptFile:
    @patch("mycryptopony.commands.pexpect.spawn")
    def test_passphrase_success(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "test.txt.age")
        mock_child = MagicMock()
        mock_child.exitstatus = 0
        mock_child.signalstatus = None
        mock_child.before = b""
        mock_spawn.return_value = mock_child
        mock_child.wait.side_effect = lambda: source.with_suffix("").write_bytes(b"plain")

        ok, msg = age_decrypt_file(source, passphrase="secret123")
        assert ok is True
        assert "Decrypted" in msg
        mock_child.close.assert_called_once()

    @patch("mycryptopony.commands.run_cmd")
    def test_identity_success(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "test.txt.age")
        identity = _existing(tmp_path, "key.txt")

        def decrypt(_cmd: list[str], **_kwargs: object) -> tuple[int, str, str]:
            source.with_suffix("").write_bytes(b"plain")
            return 0, "", ""

        mock_run_cmd.side_effect = decrypt
        ok, msg = age_decrypt_file(source, identity=identity)
        assert ok is True
        assert "Decrypted" in msg

    def test_no_passphrase_no_identity(self, tmp_path: Path) -> None:
        ok, msg = age_decrypt_file(_existing(tmp_path, "test.txt.age"))
        assert ok is False
        assert "Passphrase or identity file required" in msg

    @patch(
        "mycryptopony.commands.pexpect.spawn",
        side_effect=pexpect.ExceptionPexpect(
            "The command was not found or was not executable: age"
        ),
    )
    def test_age_not_found(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        ok, msg = age_decrypt_file(_existing(tmp_path, "test.txt.age"), passphrase="secret")
        assert ok is False
        assert "age not found" in msg
        assert "brew install age" in msg

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_child_closed_on_interaction_error(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        mock_child = MagicMock()
        mock_child.expect.side_effect = pexpect.ExceptionPexpect("prompt not seen")
        mock_spawn.return_value = mock_child

        ok, _ = age_decrypt_file(_existing(tmp_path, "test.txt.age"), passphrase="secret")
        assert ok is False
        mock_child.close.assert_called_once()


# ---------------------------------------------------------------------------
# minisign_sign_file tests
# ---------------------------------------------------------------------------
class TestMinisignSignFile:
    @patch("mycryptopony.commands.pexpect.spawn")
    def test_success(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "test.txt")
        key = _existing(tmp_path, "minisign.key")
        mock_child = MagicMock()
        mock_child.exitstatus = 0
        mock_child.signalstatus = None
        mock_child.before = b""
        mock_spawn.return_value = mock_child
        mock_child.wait.side_effect = lambda: Path(f"{source}.minisig").write_bytes(b"sig")

        ok, msg = minisign_sign_file(
            source, sig_path=None, secret_key_path=str(key), passphrase="mypass"
        )
        assert ok is True
        assert "Signature created" in msg
        mock_child.sendline.assert_called_once_with("mypass")
        mock_child.close.assert_called_once()

    @patch(
        "mycryptopony.commands.pexpect.spawn",
        side_effect=pexpect.ExceptionPexpect(
            "The command was not found or was not executable: minisign"
        ),
    )
    def test_minisign_not_found(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "test.txt")
        key = _existing(tmp_path, "minisign.key")
        ok, msg = minisign_sign_file(source, None, str(key), "pass")
        assert ok is False
        assert "minisign not found" in msg
        assert "brew install minisign" in msg

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_child_closed_on_interaction_error(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "test.txt")
        key = _existing(tmp_path, "minisign.key")
        mock_child = MagicMock()
        mock_child.expect.side_effect = pexpect.ExceptionPexpect("prompt not seen")
        mock_spawn.return_value = mock_child

        ok, _ = minisign_sign_file(source, None, str(key), "pass")
        assert ok is False
        mock_child.close.assert_called_once()


# ---------------------------------------------------------------------------
# minisign_verify_file tests
# ---------------------------------------------------------------------------
class TestMinisignVerifyFile:
    @patch("mycryptopony.commands.run_cmd")
    def test_valid_signature(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "test.txt")
        sig = _existing(tmp_path, "test.txt.minisig")
        key = _existing(tmp_path, "minisign.pub")
        mock_run_cmd.return_value = (0, "", "")
        ok, msg = minisign_verify_file(source, sig, pub_key_path=str(key))
        assert ok is True
        assert "valid" in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_invalid_signature(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "test.txt")
        sig = _existing(tmp_path, "test.txt.minisig")
        key = _existing(tmp_path, "pub.key")
        mock_run_cmd.return_value = (1, "", "signature verification failed")
        ok, msg = minisign_verify_file(source, sig, pub_key_path=str(key))
        assert ok is False
        assert "signature verification failed" in msg


# ---------------------------------------------------------------------------
# mat2_clean_file tests
# ---------------------------------------------------------------------------
class TestMat2CleanFile:
    @patch("mycryptopony.commands.run_cmd")
    def test_success(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        """Regression: mat2 writes <stem>.cleaned<suffix>, verified on disk."""
        source = tmp_path / "photo.jpg"
        source.write_bytes(b"original")
        cleaned = tmp_path / "photo.cleaned.jpg"

        def run_mat2(cmd: list[str], **_kwargs: object) -> tuple[int, str, str]:
            assert cmd == ["mat2", "--", str(source)]
            cleaned.write_bytes(b"cleaned")
            return 0, "", ""

        mock_run_cmd.side_effect = run_mat2

        ok, msg = mat2_clean_file(source)

        assert ok is True
        assert "photo.cleaned.jpg" in msg
        assert "photo.jpg.cleaned" not in msg
        assert cleaned.is_file()

    @patch("mycryptopony.commands.run_cmd")
    def test_failure(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "weird.xyz")
        mock_run_cmd.return_value = (1, "", "unsupported format")
        ok, msg = mat2_clean_file(source)
        assert ok is False
        assert "unsupported format" in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_missing_cleaned_file_is_failure(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        """Regression: a zero exit without the cleaned file is not success."""
        source = _existing(tmp_path, "photo.jpg")
        mock_run_cmd.return_value = (0, "", "")
        ok, msg = mat2_clean_file(source)
        assert ok is False
        assert "photo.cleaned.jpg" in msg
        assert "not found" in msg.lower()


# ---------------------------------------------------------------------------
# rhash_generate_hash tests
# ---------------------------------------------------------------------------
class TestRhashGenerateHash:
    @patch("mycryptopony.commands.run_cmd")
    def test_success(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "doc.pdf")

        def make_hash(_cmd: list[str], **_kwargs: object) -> tuple[int, str, str]:
            Path(f"{source}.sha512").write_text("a" * 128 + "  doc.pdf\n")
            return 0, "", ""

        mock_run_cmd.side_effect = make_hash
        ok, msg = rhash_generate_hash(source, "sha512")
        assert ok is True
        assert "doc.pdf.sha512" in msg

        # Verify the command was built correctly
        cmd = mock_run_cmd.call_args[0][0]
        assert "--sha512" in cmd
        assert "-o" in cmd

    @patch("mycryptopony.commands.run_cmd")
    def test_failure(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "doc.pdf")
        mock_run_cmd.return_value = (1, "", "rhash error")
        ok, msg = rhash_generate_hash(source, "blake3")
        assert ok is False
        assert "rhash error" in msg

    @pytest.mark.parametrize("algorithm", ["md5", "sha1", "SHA512", ""])
    @patch("mycryptopony.commands.run_cmd")
    def test_unsupported_algorithm_rejected(self, mock_run_cmd: MagicMock, algorithm: str) -> None:
        """Regression: only sha512 and blake3 are accepted at the boundary."""
        ok, msg = rhash_generate_hash(Path("/tmp/doc.pdf"), algorithm)
        assert ok is False
        assert "Unsupported" in msg
        mock_run_cmd.assert_not_called()


# ---------------------------------------------------------------------------
# rhash_verify_hash tests
# ---------------------------------------------------------------------------
class TestRhashVerifyHash:
    @patch("mycryptopony.commands.run_cmd")
    def test_hash_matches(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        expected_hash = "a" * 128
        hash_file = tmp_path / "file.txt.sha512"
        hash_file.write_text(f"{expected_hash}  file.txt\n")
        target = _existing(tmp_path, "file.txt")

        mock_run_cmd.return_value = (0, f"{expected_hash}  file.txt\n", "")

        ok, msg = rhash_verify_hash(hash_file, target)
        assert ok is True
        assert "matches" in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_hash_mismatch(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        hash_file = tmp_path / "file.txt.sha512"
        hash_file.write_text("a" * 128 + "  file.txt\n")
        target = _existing(tmp_path, "file.txt")
        mock_run_cmd.return_value = (0, "b" * 128 + "  file.txt\n", "")

        ok, msg = rhash_verify_hash(hash_file, target)
        assert ok is False
        assert "mismatch" in msg

    def test_unsupported_extension(self, tmp_path: Path) -> None:
        hash_file = tmp_path / "file.txt.md5"
        hash_file.write_text("abc123  file.txt\n")

        ok, msg = rhash_verify_hash(hash_file, tmp_path / "file.txt")
        assert ok is False
        assert "Unsupported" in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_target_file_actually_used(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        """Regression test: target_file_path must be passed to rhash."""
        hash_file = tmp_path / "file.txt.sha512"
        hash_file.write_text("a" * 128 + "  file.txt\n")

        target_file = tmp_path / "different_file.bin"
        target_file.write_bytes(b"some content")

        mock_run_cmd.return_value = (0, "a" * 128 + "  different_file.bin\n", "")

        rhash_verify_hash(hash_file, target_file)

        cmd = mock_run_cmd.call_args[0][0]
        assert str(target_file) in cmd
        assert str(hash_file) not in cmd

    @patch("mycryptopony.commands.run_cmd")
    def test_rhash_failure(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        hash_file = tmp_path / "file.txt.sha512"
        hash_file.write_text("a" * 128 + "  file.txt\n")
        target = _existing(tmp_path, "file.txt")

        mock_run_cmd.return_value = (1, "", "rhash crashed")

        ok, msg = rhash_verify_hash(hash_file, target)
        assert ok is False
        assert "rhash crashed" in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_unreadable_hash_file(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        """Pre-flight: a missing hash file is rejected before rhash runs."""
        hash_file = tmp_path / "nonexistent.sha512"
        target = _existing(tmp_path, "file.txt")
        mock_run_cmd.return_value = (0, "a" * 128 + "  file.txt\n", "")

        ok, msg = rhash_verify_hash(hash_file, target)
        assert ok is False
        assert "Hash file not found" in msg
        assert "not found" in msg.lower()
        mock_run_cmd.assert_not_called()


# ---------------------------------------------------------------------------
# croc_send tests
# ---------------------------------------------------------------------------
class TestCrocSend:
    @patch("mycryptopony.commands.run_cmd")
    def test_success_with_code(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        payload = _existing(tmp_path, "file.txt")
        mock_run_cmd.return_value = (0, "Code is: puma-moral-builder\n", "Sending...\n")
        ok, msg = croc_send(payload)
        assert ok is True
        assert "puma-moral-builder" in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_success_without_code(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        payload = _existing(tmp_path, "file.txt")
        mock_run_cmd.return_value = (0, "Sent.\n", "")
        ok, msg = croc_send(payload)
        assert ok is True
        assert "code not found" in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_failure(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        payload = _existing(tmp_path, "file.txt")
        mock_run_cmd.return_value = (1, "", "connection refused")
        ok, msg = croc_send(payload)
        assert ok is False
        assert "connection refused" in msg


# ---------------------------------------------------------------------------
# croc_receive tests
# ---------------------------------------------------------------------------
class TestCrocReceive:
    @patch("mycryptopony.commands.run_cmd")
    def test_success(self, mock_run_cmd: MagicMock) -> None:
        mock_run_cmd.return_value = (0, "File received.\n", "")
        ok, msg = croc_receive("puma-moral-builder")
        assert ok is True
        assert "Received" in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_failure(self, mock_run_cmd: MagicMock) -> None:
        mock_run_cmd.return_value = (1, "", "code expired")
        ok, msg = croc_receive("bad-code")
        assert ok is False
        assert "code expired" in msg


# ---------------------------------------------------------------------------
# croc overwrite safety and code validation
# ---------------------------------------------------------------------------
class TestCrocSafety:
    @patch("mycryptopony.commands.run_cmd")
    def test_receive_default_does_not_overwrite(self, mock_run_cmd: MagicMock) -> None:
        mock_run_cmd.return_value = (0, "File received.\n", "")
        assert croc_receive("puma-moral-builder")[0] is True
        assert "--overwrite" not in mock_run_cmd.call_args[0][0]

    @patch("mycryptopony.commands.run_cmd")
    def test_receive_overwrite_is_opt_in(self, mock_run_cmd: MagicMock) -> None:
        mock_run_cmd.return_value = (0, "File received.\n", "")
        assert croc_receive("puma-moral-builder", overwrite=True)[0] is True
        assert "--overwrite" in mock_run_cmd.call_args[0][0]

    @patch("mycryptopony.commands.run_cmd")
    def test_send_default_does_not_overwrite(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        mock_run_cmd.return_value = (0, "Sent.\n", "")
        assert croc_send(_existing(tmp_path, "file.txt"))[0] is True
        assert "--overwrite" not in mock_run_cmd.call_args[0][0]

    @patch("mycryptopony.commands.run_cmd")
    def test_send_overwrite_is_opt_in(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        mock_run_cmd.return_value = (0, "Sent.\n", "")
        assert croc_send(_existing(tmp_path, "file.txt"), overwrite=True)[0] is True
        assert "--overwrite" in mock_run_cmd.call_args[0][0]

    @pytest.mark.parametrize(
        "code",
        [
            "",
            "ab",
            "-puma-moral",
            "puma-moral-",
            "puma--moral",
            "puma moral",
            "puma_moral",
            "puma/moral",
            "puma.moral",
            "a" * 65,
        ],
    )
    @patch("mycryptopony.commands.run_cmd")
    def test_bad_code_rejected_before_spawn(self, mock_run_cmd: MagicMock, code: str) -> None:
        """Regression: only code-like tokens reach croc."""
        ok, msg = croc_receive(code)
        assert ok is False
        assert "code" in msg.lower()
        mock_run_cmd.assert_not_called()

    @pytest.mark.parametrize("code", ["puma-moral-builder", "abc123", "a" * 64, "ABC-123"])
    @patch("mycryptopony.commands.run_cmd")
    def test_good_code_accepted(self, mock_run_cmd: MagicMock, code: str) -> None:
        mock_run_cmd.return_value = (0, "File received.\n", "")
        assert croc_receive(code)[0] is True
        assert code in mock_run_cmd.call_args[0][0]


# ---------------------------------------------------------------------------
# Human-readable detailed reports
# ---------------------------------------------------------------------------
class TestDetailedReports:
    @patch("mycryptopony.commands.run_cmd")
    def test_mat2_report_includes_before_and_after_sizes(
        self, mock_run_cmd: MagicMock, tmp_path: Path
    ) -> None:
        source = tmp_path / "photo.jpg"
        source.write_bytes(b"x" * 100)

        def fake_mat2(cmd: list[str], **_kwargs: object) -> tuple[int, str, str]:
            (tmp_path / "photo.cleaned.jpg").write_bytes(b"y" * 80)
            return 0, "", ""

        mock_run_cmd.side_effect = fake_mat2
        ok, msg = mat2_clean_file(source)
        assert ok is True
        assert "bytes before" in msg and "100" in msg
        assert "bytes after" in msg and "80" in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_hash_report_includes_digest(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "doc.pdf")
        digest = "a" * 128

        def make_hash(_cmd: list[str], **_kwargs: object) -> tuple[int, str, str]:
            Path(f"{source}.sha512").write_text(f"{digest}  doc.pdf\n")
            return 0, "", ""

        mock_run_cmd.side_effect = make_hash
        ok, msg = rhash_generate_hash(source, "sha512")
        assert ok is True
        assert "Algorithm" in msg and digest in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_verify_report_shows_expected_and_computed(
        self, mock_run_cmd: MagicMock, tmp_path: Path
    ) -> None:
        expected, computed = "a" * 128, "b" * 128
        hash_file = tmp_path / "file.sha512"
        hash_file.write_text(f"{expected}  file\n")
        target = _existing(tmp_path, "file")
        mock_run_cmd.return_value = (0, f"{computed}  file\n", "")
        ok, msg = rhash_verify_hash(hash_file, target)
        assert ok is False
        assert "expected" in msg.lower() and "computed" in msg.lower()

    @patch("mycryptopony.commands.run_cmd")
    def test_croc_send_report_includes_code_and_size(
        self, mock_run_cmd: MagicMock, tmp_path: Path
    ) -> None:
        payload = tmp_path / "file.txt"
        payload.write_bytes(b"hello")
        mock_run_cmd.return_value = (0, "Code is: puma-moral-builder\n", "")
        ok, msg = croc_send(payload)
        assert ok is True
        assert "puma-moral-builder" in msg and "bytes" in msg


# ---------------------------------------------------------------------------
# Interactive runner: exit status, timeouts and secret redaction
# ---------------------------------------------------------------------------
class TestInteractiveHardening:
    @patch("mycryptopony.commands.pexpect.spawn")
    def test_exitstatus_none_until_wait(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        """Regression: pexpect 4.9 reports exitstatus None until wait() is called."""
        source = tmp_path / "msg.txt"
        source.write_text("hello")
        child = MagicMock()
        child.exitstatus = None
        child.signalstatus = None
        child.before = b""

        def finish() -> None:
            child.exitstatus = 0
            Path(f"{source}.age").write_bytes(b"cipher")

        child.wait.side_effect = finish
        mock_spawn.return_value = child

        ok, msg = age_encrypt_file(source, passphrase="secret")

        assert ok is True, msg
        child.wait.assert_called_once()
        mock_child_close = child.close
        mock_child_close.assert_called_once()

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_signal_is_not_success(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        source = tmp_path / "msg.txt"
        source.write_text("hello")
        child = MagicMock()
        child.exitstatus = 0
        child.signalstatus = 9
        child.before = b"killed"
        mock_spawn.return_value = child

        ok, msg = age_encrypt_file(source, passphrase="secret")

        assert ok is False
        assert "terminated by signal 9" in msg

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_answer_is_redacted_from_failure(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        source = tmp_path / "msg.txt"
        source.write_text("hello")
        child = MagicMock()
        child.exitstatus = 1
        child.signalstatus = None
        child.before = b"Enter passphrase: supersecret\r\nbad password\n"
        mock_spawn.return_value = child

        ok, msg = age_encrypt_file(source, passphrase="supersecret")

        assert ok is False
        assert "supersecret" not in msg
        assert "***" in msg

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_eof_before_prompt_has_distinct_message(
        self, mock_spawn: MagicMock, tmp_path: Path
    ) -> None:
        source = tmp_path / "msg.txt"
        source.write_text("hello")
        child = MagicMock()
        child.exitstatus = 1
        child.signalstatus = None
        child.before = b""
        child.expect.side_effect = [1]
        mock_spawn.return_value = child

        ok, msg = age_encrypt_file(source, passphrase="secret")

        assert ok is False
        assert "did not ask for a passphrase" in msg
        assert "without a password" in msg

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_prompt_timeout_message(self, mock_spawn: MagicMock) -> None:
        child = MagicMock()
        child.expect.side_effect = pexpect.TIMEOUT("prompt")
        mock_spawn.return_value = child

        ok, msg = _run_interactive("age", ["x"], [("passphrase", "pw")], "ok")

        assert ok is False
        assert msg == "age did not prompt within 20s"
        assert child.expect.call_args.kwargs["timeout"] == 20

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_operation_timeout_uses_given_timeout(self, mock_spawn: MagicMock) -> None:
        child = MagicMock()
        child.expect.side_effect = [0, pexpect.TIMEOUT("eof")]
        mock_spawn.return_value = child

        ok, msg = _run_interactive("age", ["x"], [("passphrase", "pw")], "ok", timeout=5)

        assert ok is False
        assert msg == "age operation timed out after 5s"
        assert mock_spawn.call_args.kwargs["timeout"] == 5

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_pexpect_exception_is_short_and_control_free(self, mock_spawn: MagicMock) -> None:
        child = MagicMock()
        child.expect.side_effect = pexpect.ExceptionPexpect("\x1b[31m" + "x" * 500)
        mock_spawn.return_value = child

        ok, msg = _run_interactive("age", ["x"], [], "ok")

        assert ok is False
        assert len(msg) <= 300
        assert "\x1b" not in msg


# ---------------------------------------------------------------------------
# Pre-flight validation and report safety
# ---------------------------------------------------------------------------
class TestPreFlightAndReports:
    @patch("mycryptopony.commands.pexpect.spawn")
    def test_missing_input_is_rejected_before_spawn(
        self, mock_spawn: MagicMock, tmp_path: Path
    ) -> None:
        ok, msg = age_encrypt_file(tmp_path / "absent.txt", passphrase="pw")
        assert ok is False
        assert "Input file not found" in msg
        mock_spawn.assert_not_called()

    @patch("mycryptopony.commands.run_cmd")
    def test_missing_identity_is_rejected(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "msg.age")
        ok, msg = age_decrypt_file(source, identity=tmp_path / "absent.key")
        assert ok is False
        assert "Identity file not found" in msg
        mock_run_cmd.assert_not_called()

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_missing_secret_key_is_rejected(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "msg.txt")
        ok, msg = minisign_sign_file(source, None, str(tmp_path / "absent.key"), "pw")
        assert ok is False
        assert "Secret key file not found" in msg
        mock_spawn.assert_not_called()

    @patch("mycryptopony.commands.run_cmd")
    def test_missing_public_key_is_rejected(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "msg.txt")
        sig = _existing(tmp_path, "msg.minisig")
        ok, msg = minisign_verify_file(source, sig, str(tmp_path / "absent.pub"))
        assert ok is False
        assert "Public key file not found" in msg
        mock_run_cmd.assert_not_called()

    @patch("mycryptopony.commands.run_cmd")
    def test_missing_signature_is_rejected(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "msg.txt")
        key = _existing(tmp_path, "key.pub")
        ok, msg = minisign_verify_file(source, tmp_path / "absent.minisig", str(key))
        assert ok is False
        assert "Signature file not found" in msg
        mock_run_cmd.assert_not_called()

    @patch("mycryptopony.commands.run_cmd")
    def test_missing_target_is_rejected(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        hash_file = tmp_path / "file.sha512"
        hash_file.write_text("a" * 128 + "  file\n")
        ok, msg = rhash_verify_hash(hash_file, tmp_path / "absent.bin")
        assert ok is False
        assert "Target file not found" in msg
        mock_run_cmd.assert_not_called()

    @patch("mycryptopony.commands.run_cmd")
    def test_bad_recipient_is_rejected(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "msg.txt")
        ok, msg = age_encrypt_file(source, recipient="--recipient evil")
        assert ok is False
        assert "Invalid recipient" in msg
        assert "age1" in msg and "ssh-" in msg
        mock_run_cmd.assert_not_called()

    @pytest.mark.parametrize("recipient", ["age1xyz123", "ssh-ed25519 AAAA"])
    @patch("mycryptopony.commands.run_cmd")
    def test_supported_recipients_pass_preflight(
        self, mock_run_cmd: MagicMock, recipient: str, tmp_path: Path
    ) -> None:
        source = _existing(tmp_path, "msg.txt")

        def encrypt(_cmd: list[str], **_kwargs: object) -> tuple[int, str, str]:
            Path(f"{source}.age").write_bytes(b"cipher")
            return 0, "", ""

        mock_run_cmd.side_effect = encrypt
        assert age_encrypt_file(source, recipient=recipient)[0] is True

    @patch("mycryptopony.commands.run_cmd")
    def test_input_directory_is_not_a_file(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        ok, msg = mat2_clean_file(tmp_path)
        assert ok is False
        assert "Input path is not a file" in msg
        mock_run_cmd.assert_not_called()

    @patch("mycryptopony.commands.run_cmd")
    def test_croc_send_accepts_directory(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        folder = tmp_path / "folder"
        folder.mkdir()
        mock_run_cmd.return_value = (0, "Sent.\n", "")
        assert croc_send(folder)[0] is True

    @patch("mycryptopony.commands.run_cmd")
    def test_croc_send_missing_path_rejected(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        ok, msg = croc_send(tmp_path / "absent")
        assert ok is False
        assert "Input path not found" in msg
        mock_run_cmd.assert_not_called()

    def test_report_sanitizes_controls_and_keeps_rows_single_line(self) -> None:
        headline = "\x1b[31mEncrypted\x1b[0m"
        forged = "/tmp/a\n  tool    evil\nfile"
        report = _report(headline, [("tool", "age"), ("output", forged)])
        lines = report.splitlines()
        assert len(lines) == 3
        assert lines[0] == "Encrypted"
        assert "\x1b" not in report
        assert lines[1].startswith("  tool")
        assert lines[2].startswith("  output")
        assert sum(line.startswith("  tool") for line in lines) == 1
        assert "\\n" in lines[2]


# ---------------------------------------------------------------------------
# Overwrite guards, post-flight artifacts and permissions
# ---------------------------------------------------------------------------
class TestOutputSafety:
    @patch("mycryptopony.commands.pexpect.spawn")
    def test_existing_age_output_is_refused(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "msg.txt")
        Path(f"{source}.age").write_bytes(b"old")
        ok, msg = age_encrypt_file(source, passphrase="pw")
        assert ok is False
        assert "Output already exists" in msg and "refusing to overwrite" in msg
        mock_spawn.assert_not_called()

    @patch("mycryptopony.commands.run_cmd")
    def test_existing_decrypt_output_is_refused(
        self, mock_run_cmd: MagicMock, tmp_path: Path
    ) -> None:
        source = _existing(tmp_path, "msg.age")
        _existing(tmp_path, "msg")
        ok, msg = age_decrypt_file(source, passphrase="pw")
        assert ok is False
        assert "Output already exists" in msg
        mock_run_cmd.assert_not_called()

    @patch("mycryptopony.commands.run_cmd")
    def test_symlink_output_is_refused(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "doc.pdf")
        (tmp_path / "doc.pdf.sha512").symlink_to(tmp_path / "elsewhere")
        ok, msg = rhash_generate_hash(source, "sha512")
        assert ok is False
        assert "Output already exists" in msg
        mock_run_cmd.assert_not_called()

    @patch("mycryptopony.commands.run_cmd")
    def test_existing_cleaned_file_is_refused(
        self, mock_run_cmd: MagicMock, tmp_path: Path
    ) -> None:
        source = _existing(tmp_path, "photo.jpg")
        _existing(tmp_path, "photo.cleaned.jpg")
        ok, msg = mat2_clean_file(source)
        assert ok is False
        assert "Output already exists" in msg
        mock_run_cmd.assert_not_called()

    @patch("mycryptopony.commands.run_cmd")
    def test_success_without_output_is_failure(
        self, mock_run_cmd: MagicMock, tmp_path: Path
    ) -> None:
        source = _existing(tmp_path, "msg.txt")
        mock_run_cmd.return_value = (0, "", "")
        ok, msg = age_encrypt_file(source, recipient="age1abc...")
        assert ok is False
        assert "age reported success but created no output" in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_zero_size_cleaned_file_is_failure(
        self, mock_run_cmd: MagicMock, tmp_path: Path
    ) -> None:
        source = _existing(tmp_path, "photo.jpg")

        def empty(_cmd: list[str], **_kwargs: object) -> tuple[int, str, str]:
            _existing(tmp_path, "photo.cleaned.jpg", b"")
            return 0, "", ""

        mock_run_cmd.side_effect = empty
        ok, msg = mat2_clean_file(source)
        assert ok is False
        assert "mat2 reported success but created no output" in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_digest_is_read_from_hash_file(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "doc.pdf")
        digest = "d" * 128

        def make_hash(_cmd: list[str], **_kwargs: object) -> tuple[int, str, str]:
            Path(f"{source}.sha512").write_text(f"{digest}  doc.pdf\n")
            return 0, "", ""

        mock_run_cmd.side_effect = make_hash
        ok, msg = rhash_generate_hash(source, "sha512")
        assert ok is True
        assert digest in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_decrypted_output_is_private(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "msg.age")
        identity = _existing(tmp_path, "key.txt")
        out = tmp_path / "msg"

        def decrypt(_cmd: list[str], **_kwargs: object) -> tuple[int, str, str]:
            out.write_bytes(b"plain")
            out.chmod(0o644)
            return 0, "", ""

        mock_run_cmd.side_effect = decrypt
        assert age_decrypt_file(source, identity=identity)[0] is True
        assert out.stat().st_mode & 0o777 == 0o600

    @patch("mycryptopony.commands.run_cmd")
    def test_cleaned_output_is_private(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "photo.jpg")
        cleaned = tmp_path / "photo.cleaned.jpg"

        def clean(_cmd: list[str], **_kwargs: object) -> tuple[int, str, str]:
            cleaned.write_bytes(b"cleaned")
            cleaned.chmod(0o644)
            return 0, "", ""

        mock_run_cmd.side_effect = clean
        assert mat2_clean_file(source)[0] is True
        assert cleaned.stat().st_mode & 0o777 == 0o600


# ---------------------------------------------------------------------------
# CLI invocation: absolute programs, separators, croc destination, timeouts
# ---------------------------------------------------------------------------
class TestCliHardening:
    @patch("mycryptopony.commands.shutil.which", return_value="/usr/bin/echo")
    @patch("mycryptopony.commands.subprocess.run")
    def test_run_cmd_devnull_and_absolute_program(
        self, mock_run: MagicMock, mock_which: MagicMock
    ) -> None:
        mock_run.return_value = MagicMock(returncode=0, stdout=b"", stderr=b"")
        run_cmd(["echo", "hi"])
        assert mock_run.call_args.args[0] == ["/usr/bin/echo", "hi"]
        assert mock_run.call_args.kwargs["stdin"] is subprocess.DEVNULL
        assert "input" not in mock_run.call_args.kwargs

    @patch("mycryptopony.commands.shutil.which", return_value="/usr/bin/age")
    @patch("mycryptopony.commands.subprocess.run")
    def test_run_cmd_passes_input_data(self, mock_run: MagicMock, mock_which: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0, stdout=b"", stderr=b"")
        run_cmd(["age"], input_data=b"pw\n")
        assert mock_run.call_args.kwargs["input"] == b"pw\n"
        assert "stdin" not in mock_run.call_args.kwargs

    @patch("mycryptopony.commands.run_cmd")
    def test_age_uses_separator_and_absolute_paths(
        self, mock_run_cmd: MagicMock, tmp_path: Path
    ) -> None:
        source = _existing(tmp_path, "-dash.txt")

        def encrypt(_cmd: list[str], **_kwargs: object) -> tuple[int, str, str]:
            Path(f"{source}.age").write_bytes(b"cipher")
            return 0, "", ""

        mock_run_cmd.side_effect = encrypt
        assert age_encrypt_file(source, recipient="age1abc...")[0] is True
        cmd = mock_run_cmd.call_args.args[0]
        assert "--" in cmd
        assert cmd[-1] == str(source.resolve())
        assert all(arg.startswith("/") for arg in cmd[cmd.index("--") + 1 :])

    @patch("mycryptopony.commands.run_cmd")
    def test_rhash_and_croc_use_separator(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "doc.pdf")

        def make_hash(_cmd: list[str], **_kwargs: object) -> tuple[int, str, str]:
            Path(f"{source}.sha512").write_text("a" * 128 + "  doc.pdf\n")
            return 0, "", ""

        mock_run_cmd.side_effect = make_hash
        assert rhash_generate_hash(source, "sha512")[0] is True
        assert "--" in mock_run_cmd.call_args.args[0]

        mock_run_cmd.side_effect = None
        mock_run_cmd.return_value = (0, "Sent.\n", "")
        assert croc_send(source)[0] is True
        assert ["send", "--", str(source.resolve())] == mock_run_cmd.call_args.args[0][-3:]

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_minisign_has_no_separator_but_absolute_paths(
        self, mock_spawn: MagicMock, tmp_path: Path
    ) -> None:
        source = _existing(tmp_path, "msg.txt")
        key = _existing(tmp_path, "key")
        child = MagicMock()
        child.exitstatus = 0
        child.signalstatus = None
        child.before = b""

        def finish() -> None:
            Path(f"{source}.minisig").write_bytes(b"sig")

        child.wait.side_effect = finish
        mock_spawn.return_value = child
        assert minisign_sign_file(source, None, str(key), "pw")[0] is True
        args = mock_spawn.call_args.args[1]
        assert "--" not in args
        assert all(arg.startswith("/") for arg in args if arg not in {"-S", "-x", "-s", "-m"})

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_passwordless_minisign_signs_on_eof(
        self, mock_spawn: MagicMock, tmp_path: Path
    ) -> None:
        source = _existing(tmp_path, "msg.txt")
        key = _existing(tmp_path, "key")
        child = MagicMock()
        child.exitstatus = None
        child.signalstatus = None
        child.before = b""
        child.expect.return_value = 1  # EOF while waiting for Password:

        def finish() -> None:
            child.exitstatus = 0
            Path(f"{source}.minisig").write_bytes(b"sig")

        child.wait.side_effect = finish
        mock_spawn.return_value = child

        ok, msg = minisign_sign_file(source, None, str(key), passphrase="")

        assert ok is True, msg
        child.sendline.assert_not_called()
        child.wait.assert_called_once()

    @patch("mycryptopony.commands.run_cmd")
    def test_croc_receive_destination_uses_out_and_long_timeout(
        self, mock_run_cmd: MagicMock, tmp_path: Path
    ) -> None:
        destination = tmp_path / "inbox"
        destination.mkdir()
        mock_run_cmd.return_value = (0, "Received.\n", "")
        assert croc_receive("puma-moral-builder", destination=destination)[0] is True
        cmd = mock_run_cmd.call_args.args[0]
        assert "--out" in cmd and str(destination) in cmd
        assert mock_run_cmd.call_args.kwargs["timeout"] == 3600

    @patch("mycryptopony.commands.run_cmd")
    def test_croc_destination_must_be_existing_directory(
        self, mock_run_cmd: MagicMock, tmp_path: Path
    ) -> None:
        ok, msg = croc_receive("puma-moral-builder", destination=tmp_path / "absent")
        assert ok is False
        assert "Destination directory not found" in msg
        file_as_dir = _existing(tmp_path, "afile")
        ok, msg = croc_receive("puma-moral-builder", destination=file_as_dir)
        assert ok is False
        assert "Destination is not a directory" in msg
        mock_run_cmd.assert_not_called()

    @patch("mycryptopony.commands.run_cmd")
    def test_wrapper_timeout_is_forwarded(self, mock_run_cmd: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "doc.pdf")
        hash_file = tmp_path / "doc.pdf.sha512"
        hash_file.write_text("a" * 128 + "  doc.pdf\n")
        mock_run_cmd.return_value = (0, "a" * 128 + "  doc.pdf\n", "")
        assert rhash_verify_hash(hash_file, source, timeout=7)[0] is True
        assert mock_run_cmd.call_args.kwargs["timeout"] == 7

        mock_run_cmd.return_value = (0, "Sent.\n", "")
        assert croc_send(source, timeout=11)[0] is True
        assert mock_run_cmd.call_args.kwargs["timeout"] == 11

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_interactive_timeout_is_forwarded(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "msg.txt")
        child = MagicMock()
        child.exitstatus = 0
        child.signalstatus = None
        child.before = b""

        def finish() -> None:
            Path(f"{source}.age").write_bytes(b"cipher")

        child.wait.side_effect = finish
        mock_spawn.return_value = child
        assert age_encrypt_file(source, passphrase="pw", timeout=13)[0] is True
        assert mock_spawn.call_args.kwargs["timeout"] == 13


class TestWrapperErrorSanitizing:
    @patch("mycryptopony.commands.run_cmd")
    def test_croc_failure_stderr_is_sanitized(
        self, mock_run_cmd: MagicMock, tmp_path: Path
    ) -> None:
        source = _existing(tmp_path, "file.txt")
        raw = "\x1b[31m" + "x" * 500
        mock_run_cmd.return_value = (1, "", raw)
        ok, msg = croc_send(source)
        assert ok is False
        assert "\x1b" not in msg
        assert len(msg) <= 300


class TestSigOutputAndCrocCode:
    @patch("mycryptopony.commands.pexpect.spawn")
    def test_existing_signature_is_refused(self, mock_spawn: MagicMock, tmp_path: Path) -> None:
        source = _existing(tmp_path, "msg.txt")
        key = _existing(tmp_path, "key")
        _existing(tmp_path, "msg.txt.minisig")
        ok, msg = minisign_sign_file(source, None, str(key), "pw")
        assert ok is False
        assert "Output already exists" in msg
        assert "refusing to overwrite" in msg
        mock_spawn.assert_not_called()

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_relative_sig_path_is_resolved(
        self, mock_spawn: MagicMock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        source = _existing(tmp_path, "msg.txt")
        key = _existing(tmp_path, "key")
        child = MagicMock()
        child.exitstatus = 0
        child.signalstatus = None
        child.before = b""
        child.wait.side_effect = lambda: (tmp_path / "sig.minisig").write_bytes(b"sig")
        mock_spawn.return_value = child

        ok, msg = minisign_sign_file(source, Path("sig.minisig"), str(key), "pw")

        assert ok is True
        absolute = str((tmp_path / "sig.minisig").resolve())
        assert absolute in msg
        assert absolute in mock_spawn.call_args.args[1]

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_missing_signature_after_prompt_is_failure(
        self, mock_spawn: MagicMock, tmp_path: Path
    ) -> None:
        source = _existing(tmp_path, "msg.txt")
        key = _existing(tmp_path, "key")
        child = MagicMock()
        child.exitstatus = 0
        child.signalstatus = None
        child.before = b""
        mock_spawn.return_value = child

        ok, msg = minisign_sign_file(source, None, str(key), "pw")

        assert ok is False
        assert "created no output" in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_garbage_croc_code_is_not_reported(
        self, mock_run_cmd: MagicMock, tmp_path: Path
    ) -> None:
        payload = _existing(tmp_path, "file.txt")
        mock_run_cmd.return_value = (0, "Code is: \x1b[31m!!evil!!\x1b[0m\n", "")
        ok, msg = croc_send(payload)
        assert ok is True
        assert "!!evil!!" not in msg
        assert "\x1b" not in msg
        assert "code not found" in msg

    @patch("mycryptopony.commands.run_cmd")
    def test_ansi_wrapped_croc_code_is_cleaned(
        self, mock_run_cmd: MagicMock, tmp_path: Path
    ) -> None:
        payload = _existing(tmp_path, "file.txt")
        mock_run_cmd.return_value = (0, "Code is: \x1b[32mpuma-moral-builder\x1b[0m\n", "")
        ok, msg = croc_send(payload)
        assert ok is True
        assert "puma-moral-builder" in msg
        assert "\x1b" not in msg

    @patch("mycryptopony.commands.pexpect.spawn")
    def test_eof_before_prompt_reports_tool_error(
        self, mock_spawn: MagicMock, tmp_path: Path
    ) -> None:
        """A failure before the prompt must show the tool's own message."""
        source = tmp_path / "file.txt"
        source.write_text("hello")
        child = MagicMock()
        child.exitstatus = 1
        child.signalstatus = None
        child.before = b"minisign: error: cannot decrypt secret key\n"
        child.expect.side_effect = [1]
        mock_spawn.return_value = child

        ok, msg = age_encrypt_file(source, passphrase="pw-9f3a1")

        assert ok is False
        assert "exited before prompting" in msg
        assert "cannot decrypt secret key" in msg


def test_minisign_dangling_symlink_output_is_refused(tmp_path: Path) -> None:
    """A dangling symlink must be refused before resolve() follows it."""
    source = tmp_path / "doc.txt"
    source.write_text("x")
    target = tmp_path / "target-dir" / "signature"
    link = tmp_path / "doc.minisig"
    link.symlink_to(target)

    ok, msg = minisign_sign_file(source, link, "unused.key", "", timeout=5)

    assert ok is False
    assert "refusing to overwrite" in msg
    assert not target.exists()
    assert link.is_symlink()
