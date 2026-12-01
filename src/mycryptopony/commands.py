"""Pure wrappers around the five external CLIs used by MyCryptoPony.

No Textual imports live here. Every wrapper returns a (bool, str) pair; external
commands are built as argument lists and never passed through a shell.
"""

from __future__ import annotations

import re
import shutil
import subprocess  # nosec B404
from pathlib import Path
from typing import NamedTuple

import pexpect

DEFAULT_CMD_TIMEOUT = 300
TOOLS = ("age", "minisign", "mat2", "rhash", "croc")

_HASH_ALGORITHMS = frozenset({"sha512", "blake3"})
_CROC_CODE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{1,62}[A-Za-z0-9]")


class ToolStatus(NamedTuple):
    """Resolved path and install hint for one external tool."""

    name: str
    path: str | None
    hint: str


def check_tools() -> list[ToolStatus]:
    """Report which of the five required tools are available on PATH."""
    return [
        ToolStatus(name=name, path=shutil.which(name), hint=f"brew install {name}")
        for name in TOOLS
    ]


def run_cmd(
    cmd: list[str],
    input_data: bytes | None = None,
    timeout: int = DEFAULT_CMD_TIMEOUT,
) -> tuple[int, str, str]:
    """Run a command without a shell and return (returncode, stdout, stderr)."""
    program = cmd[0] if cmd else "<empty>"
    try:
        proc = subprocess.run(  # nosec B603
            cmd,
            input=input_data,
            capture_output=True,
            check=False,
            timeout=timeout,
        )
        return (
            proc.returncode,
            (proc.stdout or b"").decode("utf-8", errors="replace"),
            (proc.stderr or b"").decode("utf-8", errors="replace"),
        )
    except FileNotFoundError:
        return 1, "", f"Command not found: {program}\nPlease install it and try again."
    except subprocess.TimeoutExpired:
        return 1, "", f"Command timed out after {timeout} seconds."
    except OSError as exc:
        return 1, "", f"Could not run {program}: {exc}"


def _child_output(child: pexpect.spawn[bytes]) -> str:
    """Decode the child's last output buffer without interpreting it."""
    text = child.before or ""
    if isinstance(text, bytes):
        return text.decode("utf-8", errors="replace")
    return str(text)


def _run_interactive(
    tool: str,
    args: list[str],
    steps: list[tuple[str, str]],
    success: str,
) -> tuple[bool, str]:
    """Answer prompts for an interactive tool and always close the child.

    Responses (which may be passphrases) are sent to the child only; they are
    never included in a returned message.
    """
    child: pexpect.spawn[bytes] | None = None
    try:
        child = pexpect.spawn(tool, args, timeout=DEFAULT_CMD_TIMEOUT)
        for prompt, response in steps:
            child.expect(prompt)
            child.sendline(response)
        child.expect(pexpect.EOF)
        if child.exitstatus == 0:
            return True, success
        return False, _child_output(child) or f"{tool} exited with status {child.exitstatus}"
    except pexpect.ExceptionPexpect as exc:
        message = str(exc)
        if "not found" in message or "not executable" in message:
            return False, f"{tool} not found: brew install {tool}"
        return False, f"Interaction error with {tool}: {message}"
    except OSError as exc:
        return False, f"Could not run {tool}: {exc}"
    finally:
        if child is not None:
            child.close()


def age_encrypt_file(
    input_path: Path,
    output_path: Path | None = None,
    passphrase: str | None = None,
    recipient: str | None = None,
) -> tuple[bool, str]:
    """Encrypt a file with age using a passphrase or a recipient key."""
    if output_path is None:
        output_path = input_path.with_suffix(input_path.suffix + ".age")

    if passphrase:
        return _run_interactive(
            "age",
            ["--encrypt", "-p", "--output", str(output_path), str(input_path)],
            [("Enter passphrase", passphrase), ("Confirm passphrase", passphrase)],
            f"Encrypted: {output_path}",
        )

    if recipient:
        cmd = [
            "age",
            "--encrypt",
            "--output",
            str(output_path),
            "--recipient",
            recipient,
            str(input_path),
        ]
        code, _, err = run_cmd(cmd)
        if code == 0:
            return True, f"Encrypted: {output_path}"
        return False, err

    return False, "Neither passphrase nor recipient specified"


def age_decrypt_file(
    input_path: Path,
    output_path: Path | None = None,
    passphrase: str | None = None,
    identity: Path | None = None,
) -> tuple[bool, str]:
    """Decrypt an .age file with a passphrase or an identity file."""
    if output_path is None:
        output_path = (
            input_path.with_suffix("")
            if input_path.suffix == ".age"
            else input_path.with_suffix(input_path.suffix + ".dec")
        )

    if passphrase:
        return _run_interactive(
            "age",
            ["--decrypt", "--output", str(output_path), str(input_path)],
            [("Enter passphrase", passphrase)],
            f"Decrypted: {output_path}",
        )

    if identity:
        cmd = [
            "age",
            "--decrypt",
            "--output",
            str(output_path),
            "--identity",
            str(identity),
            str(input_path),
        ]
        code, _, err = run_cmd(cmd)
        if code == 0:
            return True, f"Decrypted: {output_path}"
        return False, err

    return False, "Passphrase or identity file required"


# An empty default means the caller must supply the passphrase; no secret is stored here.
def minisign_sign_file(  # nosec B107
    input_path: Path,
    sig_path: Path | None = None,
    secret_key_path: str | None = None,
    passphrase: str = "",
) -> tuple[bool, str]:
    """Create a minisign signature, prompting for the secret key passphrase."""
    if sig_path is None:
        sig_path = input_path.with_suffix(input_path.suffix + ".minisig")
    if not secret_key_path or not secret_key_path.strip():
        secret_key_path = str(Path.home() / ".minisign" / "minisign.key")

    return _run_interactive(
        "minisign",
        ["-S", "-x", str(sig_path), "-s", secret_key_path, "-m", str(input_path)],
        [(r"[Pp]assword:", passphrase)],
        f"Signature created: {sig_path}",
    )


def minisign_verify_file(
    input_path: Path,
    sig_path: Path,
    pub_key_path: str | None = None,
) -> tuple[bool, str]:
    """Verify a minisign signature against the file and public key."""
    if not pub_key_path or not pub_key_path.strip():
        pub_key_path = str(Path.home() / ".minisign" / "minisign.pub")

    cmd = ["minisign", "-V", "-x", str(sig_path), "-p", pub_key_path, "-m", str(input_path)]
    code, _, err = run_cmd(cmd)
    if code == 0:
        return True, "Signature is valid"
    return False, err or "Signature verification failed"


def mat2_clean_file(input_path: Path) -> tuple[bool, str]:
    """Strip metadata; mat2 writes <stem>.cleaned<suffix> next to the input."""
    cleaned_path = input_path.with_name(f"{input_path.stem}.cleaned{input_path.suffix}")
    code, _, err = run_cmd(["mat2", str(input_path)])
    if code != 0:
        return False, err or "Failed to clean metadata"
    if not cleaned_path.is_file():
        return False, f"Cleaned file not found: {cleaned_path}"
    return True, f"Metadata cleaned. Created: {cleaned_path}"


def rhash_generate_hash(input_path: Path, algorithm: str) -> tuple[bool, str]:
    """Write a .sha512 or .blake3 hash file next to the input."""
    if algorithm not in _HASH_ALGORITHMS:
        return False, f"Unsupported hash algorithm: {algorithm} (use sha512 or blake3)"

    output_path = input_path.with_suffix(f"{input_path.suffix}.{algorithm}")
    cmd = ["rhash", f"--{algorithm}", "-o", str(output_path), str(input_path)]
    code, _, err = run_cmd(cmd)
    if code == 0:
        return True, f"Hash generated and saved to: {output_path}"
    return False, err or "Failed to generate hash"


def rhash_verify_hash(hash_file_path: Path, target_file_path: Path) -> tuple[bool, str]:
    """Verify that a target file matches the digest stored in a hash file."""
    algo = _get_algorithm_from_extension(hash_file_path)
    if not algo:
        return False, f"Unsupported hash file extension: {hash_file_path.suffix}"

    cmd = ["rhash", f"--{algo}", str(target_file_path)]
    code, out, err = run_cmd(cmd)
    if code != 0:
        return False, err or "Failed to compute hash of target file"

    computed_hash = _extract_hex_digest(out)
    if not computed_hash:
        return False, "Could not parse hash from rhash output"

    try:
        hash_content = hash_file_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return False, f"Could not read hash file: {exc}"

    expected_hash = _extract_hex_digest(hash_content)
    if not expected_hash:
        return False, f"Could not read hash from {hash_file_path}"

    if computed_hash == expected_hash:
        return True, "Hash matches successfully"
    return False, "Hash mismatch: file does not match the recorded hash"


def croc_send(path: Path, overwrite: bool = False) -> tuple[bool, str]:
    """Send a file or folder; overwriting on the receiver is opt-in."""
    cmd = ["croc", "--yes"]
    if overwrite:
        cmd.append("--overwrite")
    cmd.extend(["send", str(path)])

    code, out, err = run_cmd(cmd)
    combined = out + err
    if code == 0:
        match = re.search(r"Code is:\s*(\S+)", combined)
        if match:
            return True, f"Receive code: {match.group(1)}"
        return True, "Sent (code not found in output)"
    return False, err


def croc_receive(code: str, overwrite: bool = False) -> tuple[bool, str]:
    """Receive a file by croc code; never overwrite unless explicitly asked."""
    if not _is_valid_croc_code(code):
        return False, "Invalid croc code: use 3-64 letters, digits or single hyphens"

    cmd = ["croc", "--yes"]
    if overwrite:
        cmd.append("--overwrite")
    cmd.append(code)

    result, _, err = run_cmd(cmd)
    if result == 0:
        return True, "Received successfully"
    return False, err


def _is_valid_croc_code(code: str) -> bool:
    """Check that a code is a plain croc-style token, not an option or path."""
    return 3 <= len(code) <= 64 and "--" not in code and _CROC_CODE_RE.fullmatch(code) is not None


def _extract_hex_digest(text: str) -> str | None:
    """Extract the first hex digest (>=64 chars) from rhash output."""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(";") or line.startswith("#"):
            continue
        match = re.search(r"[a-fA-F0-9]{64,}", line)
        if match:
            return match.group(0).lower()
    return None


def _get_algorithm_from_extension(hash_file_path: Path) -> str | None:
    """Map a hash file extension to its algorithm name."""
    mapping = {".sha512": "sha512", ".blake3": "blake3"}
    return mapping.get(hash_file_path.suffix.lower())
