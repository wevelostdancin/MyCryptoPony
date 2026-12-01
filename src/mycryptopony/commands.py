"""Pure wrappers around the five external CLIs used by MyCryptoPony.

No Textual imports live here. Every wrapper returns a (bool, str) pair; external
commands are built as argument lists and never passed through a shell.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # nosec B404
import time
from pathlib import Path
from typing import NamedTuple

import pexpect

DEFAULT_CMD_TIMEOUT = 300
# Interactive tools must answer a prompt quickly; a slow answer is a bug, not a slow operation.
PROMPT_TIMEOUT = 20
_MAX_MESSAGE = 2000
_ERROR_MAX = 300
CROC_TIMEOUT = 3600
TOOLS = ("age", "minisign", "mat2", "rhash", "croc")

_HASH_ALGORITHMS = frozenset({"sha512", "blake3"})
_CROC_CODE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{1,62}[A-Za-z0-9]")
_ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-_])")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def resolve_path(value: str | Path) -> Path:
    """Expand ~ and resolve a user-supplied path so it can never start with '-'."""
    return Path(value).expanduser().resolve()


def sanitize_control(text: str, *, limit: int = _MAX_MESSAGE) -> str:
    """Strip terminal escape sequences and control characters from visible text."""
    cleaned = _ANSI_RE.sub("", text)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = _CONTROL_RE.sub("", cleaned).strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: max(0, limit - 3)] + "..."


def is_valid_croc_code(code: str) -> bool:
    """Check that a code is a plain croc-style token, not an option or path."""
    return 3 <= len(code) <= 64 and "--" not in code and _CROC_CODE_RE.fullmatch(code) is not None


def _size_label(path: Path) -> str:
    """Human-readable file size, with the exact byte count always present."""
    try:
        size = path.stat().st_size
    except OSError:
        return "size unknown"
    if size < 1000:
        return f"{size} bytes"
    return f"{size} bytes ({size / 1_048_576:.2f} MiB)"


def _report(headline: str, rows: list[tuple[str, str]]) -> str:
    """Build a stable report; no value may forge an extra labelled row."""

    def one_line(text: str) -> str:
        return sanitize_control(text).replace("\n", "\\n")

    return "\n".join(
        [one_line(headline), *(f"  {key:<13} {one_line(value)}" for key, value in rows)]
    )


def _check_file(path: str | Path, label: str) -> str | None:
    """Pre-flight: the named artifact must exist, be a file and be readable."""
    resolved = resolve_path(path)
    if not resolved.exists():
        return f"{label} file not found: {resolved}"
    if not resolved.is_file():
        return f"{label} path is not a file: {resolved}"
    if not os.access(resolved, os.R_OK):
        return f"{label} file is not readable: {resolved}"
    return None


def _check_recipient(recipient: str) -> str | None:
    """Pre-flight: only age and SSH recipient syntax is accepted."""
    if not (recipient.startswith("age1") or recipient.startswith("ssh-")):
        return "Invalid recipient: expected an age1... or ssh-... public key"
    return None


def _guard_output(path: Path) -> str | None:
    """Pre-flight: never clobber an existing output (or a symlink to one)."""
    if path.exists() or path.is_symlink():
        return f"Output already exists: {path} (refusing to overwrite)"
    return None


def _output_problem(path: Path, tool: str) -> str | None:
    """Post-flight: success requires a non-empty artifact on disk."""
    if not _nonempty_file(path):
        return f"{tool} reported success but created no output"
    return None


def _chmod_private(path: Path) -> None:
    """Best-effort 0600 for files that can contain plaintext."""
    try:
        path.chmod(0o600)
    except OSError:
        pass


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
    resolved = list(cmd)
    if resolved:
        found = shutil.which(resolved[0])
        if found:
            resolved[0] = found
    try:
        if input_data is None:
            proc = subprocess.run(  # nosec B603
                resolved,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=timeout,
            )
        else:
            proc = subprocess.run(  # nosec B603
                resolved,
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


def _safe_message(text: str) -> str:
    """Make an error message single-line, control-free and short."""
    return sanitize_control(text, limit=_ERROR_MAX).replace("\n", " ")


def _nonempty_file(path: Path) -> bool:
    """Post-flight check: the promised artifact exists and holds bytes."""
    try:
        return path.is_file() and path.stat().st_size > 0
    except OSError:
        return False


def _child_output(child: pexpect.spawn[bytes], responses: list[str] | None = None) -> str:
    """Decode the child buffer, redact answers, strip escapes and cap the size."""
    text = child.before or ""
    if isinstance(text, bytes):
        result = text.decode("utf-8", errors="replace")
    else:
        result = str(text)
    for response in responses or ():
        if response:
            result = result.replace(response, "***")
    return _safe_message(result)


def _child_exit_ok(child: pexpect.spawn[bytes]) -> bool:
    """pexpect sets these only after wait(); a signal is never success."""
    return child.exitstatus == 0 and not isinstance(child.signalstatus, int)


def _child_result(
    tool: str,
    child: pexpect.spawn[bytes],
    success: str,
    responses: list[str],
) -> tuple[bool, str]:
    """Interpret the child state after EOF and wait()."""
    if isinstance(child.signalstatus, int):
        return False, f"{tool} terminated by signal {child.signalstatus}"
    if child.exitstatus == 0:
        return True, success
    detail = _child_output(child, responses)
    return False, detail or f"{tool} exited with status {child.exitstatus}"


def _run_interactive(
    tool: str,
    args: list[str],
    steps: list[tuple[str, str]],
    success: str,
    *,
    timeout: int | None = None,
    eof_success_file: Path | None = None,
) -> tuple[bool, str]:
    """Answer prompts; wait for the child before trusting its exit status.

    Prompts get PROMPT_TIMEOUT, the operation gets the timeout argument. Answers
    (passphrases) are sent to the child only and are redacted from any message.
    """
    effective = timeout or DEFAULT_CMD_TIMEOUT
    responses = [response for _, response in steps]
    child: pexpect.spawn[bytes] | None = None
    try:
        child = pexpect.spawn(tool, args, timeout=effective)
        for prompt, response in steps:
            try:
                index = child.expect([prompt, pexpect.EOF], timeout=PROMPT_TIMEOUT)
            except pexpect.TIMEOUT:
                return False, f"{tool} did not prompt within {PROMPT_TIMEOUT}s"
            if index == 1:
                # A passwordless key exits before asking: wait() reveals the status.
                child.wait()
                if (
                    eof_success_file is not None
                    and _child_exit_ok(child)
                    and _nonempty_file(eof_success_file)
                ):
                    return True, success
                detail = _child_output(child, responses)
                if detail:
                    return False, f"{tool} exited before prompting: {detail}"
                return False, (
                    f"{tool} did not ask for a passphrase (possibly a key without a password)"
                )
            child.sendline(response)
        try:
            child.expect(pexpect.EOF, timeout=effective)
        except pexpect.TIMEOUT:
            return False, f"{tool} operation timed out after {effective}s"
        # pexpect 4.9 leaves exitstatus None until wait(): reap explicitly.
        child.wait()
        if (
            eof_success_file is not None
            and _child_exit_ok(child)
            and not _nonempty_file(eof_success_file)
        ):
            return False, f"{tool} reported success but created no output"
        return _child_result(tool, child, success, responses)
    except pexpect.EOF:
        detail = _child_output(child, responses) if child is not None else ""
        if detail:
            return False, f"{tool} exited before prompting: {detail}"
        return False, f"{tool} did not ask for a passphrase (possibly a key without a password)"
    except pexpect.TIMEOUT:
        return False, f"{tool} operation timed out after {effective}s"
    except pexpect.ExceptionPexpect as exc:
        message = str(exc)
        if "not found" in message or "not executable" in message:
            return False, f"{tool} not found: brew install {tool}"
        return False, _safe_message(f"Interaction error with {tool}: {message}")
    except OSError as exc:
        return False, _safe_message(f"Could not run {tool}: {exc}")
    finally:
        if child is not None:
            child.close()


def age_encrypt_file(
    input_path: Path,
    output_path: Path | None = None,
    passphrase: str | None = None,
    recipient: str | None = None,
    *,
    timeout: int | None = None,
) -> tuple[bool, str]:
    """Encrypt a file with age using a passphrase or a recipient key."""
    effective = timeout or DEFAULT_CMD_TIMEOUT
    if not passphrase and not recipient:
        return False, "Neither passphrase nor recipient specified"
    input_path = resolve_path(input_path)
    problem = _check_file(input_path, "Input")
    if problem:
        return False, problem
    if recipient:
        problem = _check_recipient(recipient)
        if problem:
            return False, problem
    if output_path is None:
        output_path = input_path.with_suffix(input_path.suffix + ".age")
    problem = _guard_output(output_path)
    if problem:
        return False, problem
    output_path = resolve_path(output_path)
    started = time.monotonic()

    if passphrase:
        ok, msg = _run_interactive(
            "age",
            ["--encrypt", "-p", "--output", str(output_path), "--", str(input_path)],
            [("Enter passphrase", passphrase), ("Confirm passphrase", passphrase)],
            f"Encrypted: {output_path}",
            timeout=effective,
        )
        if ok:
            problem = _output_problem(output_path, "age")
            if problem:
                return False, problem
            return True, _report(
                f"Encrypted: {output_path}",
                [
                    ("tool", "age"),
                    ("method", "passphrase"),
                    ("input", f"{input_path} - {_size_label(input_path)}"),
                    ("output", f"{output_path} - {_size_label(output_path)}"),
                    ("duration", f"{time.monotonic() - started:.2f} s"),
                ],
            )
        return False, msg

    if recipient:
        cmd = [
            "age",
            "--encrypt",
            "--output",
            str(output_path),
            "--recipient",
            recipient,
            "--",
            str(input_path),
        ]
        code, _, err = run_cmd(cmd, timeout=effective)
        if code == 0:
            problem = _output_problem(output_path, "age")
            if problem:
                return False, problem
            return True, _report(
                f"Encrypted: {output_path}",
                [
                    ("tool", "age"),
                    ("method", "recipient key"),
                    ("input", f"{input_path} - {_size_label(input_path)}"),
                    ("output", f"{output_path} - {_size_label(output_path)}"),
                    ("duration", f"{time.monotonic() - started:.2f} s"),
                ],
            )
        return False, _safe_message(err)

    return False, "Neither passphrase nor recipient specified"


def age_decrypt_file(
    input_path: Path,
    output_path: Path | None = None,
    passphrase: str | None = None,
    identity: Path | None = None,
    *,
    timeout: int | None = None,
) -> tuple[bool, str]:
    """Decrypt an .age file with a passphrase or an identity file."""
    effective = timeout or DEFAULT_CMD_TIMEOUT
    if not passphrase and not identity:
        return False, "Passphrase or identity file required"
    input_path = resolve_path(input_path)
    problem = _check_file(input_path, "Input")
    if problem:
        return False, problem
    if identity is not None:
        identity = resolve_path(identity)
        problem = _check_file(identity, "Identity")
        if problem:
            return False, problem
    if output_path is None:
        output_path = (
            input_path.with_suffix("")
            if input_path.suffix == ".age"
            else input_path.with_suffix(input_path.suffix + ".dec")
        )
    problem = _guard_output(output_path)
    if problem:
        return False, problem
    output_path = resolve_path(output_path)

    started = time.monotonic()
    if passphrase:
        ok, msg = _run_interactive(
            "age",
            ["--decrypt", "--output", str(output_path), "--", str(input_path)],
            [("Enter passphrase", passphrase)],
            f"Decrypted: {output_path}",
            timeout=effective,
        )
        if ok:
            problem = _output_problem(output_path, "age")
            if problem:
                return False, problem
            _chmod_private(output_path)
            return True, _report(
                f"Decrypted: {output_path}",
                [
                    ("tool", "age"),
                    ("method", "passphrase"),
                    ("input", f"{input_path} - {_size_label(input_path)}"),
                    ("output", f"{output_path} - {_size_label(output_path)}"),
                    ("duration", f"{time.monotonic() - started:.2f} s"),
                ],
            )
        return False, msg

    if identity:
        cmd = [
            "age",
            "--decrypt",
            "--output",
            str(output_path),
            "--identity",
            str(identity),
            "--",
            str(input_path),
        ]
        code, _, err = run_cmd(cmd, timeout=effective)
        if code == 0:
            problem = _output_problem(output_path, "age")
            if problem:
                return False, problem
            _chmod_private(output_path)
            return True, _report(
                f"Decrypted: {output_path}",
                [
                    ("tool", "age"),
                    ("method", "identity file"),
                    ("input", f"{input_path} - {_size_label(input_path)}"),
                    ("output", f"{output_path} - {_size_label(output_path)}"),
                    ("duration", f"{time.monotonic() - started:.2f} s"),
                ],
            )
        return False, _safe_message(err)

    return False, "Passphrase or identity file required"


# An empty default means the caller must supply the passphrase; no secret is stored here.
def minisign_sign_file(  # nosec B107
    input_path: Path,
    sig_path: Path | None = None,
    secret_key_path: str | None = None,
    passphrase: str = "",
    *,
    timeout: int | None = None,
) -> tuple[bool, str]:
    """Create a minisign signature, prompting for the secret key passphrase."""
    effective = timeout or DEFAULT_CMD_TIMEOUT
    input_path = resolve_path(input_path)
    problem = _check_file(input_path, "Input")
    if problem:
        return False, problem
    if sig_path is None:
        sig_path = input_path.with_suffix(input_path.suffix + ".minisig")
    # Guard the literal path first: resolve() follows a dangling symlink and would
    # hide it, letting minisign write through the link to an arbitrary target.
    literal_sig_path = Path(sig_path).expanduser()
    problem = _guard_output(literal_sig_path)
    if problem:
        return False, problem
    sig_path = resolve_path(literal_sig_path)
    if not secret_key_path or not secret_key_path.strip():
        secret_key_path = str(Path.home() / ".minisign" / "minisign.key")
    secret_key_path = str(resolve_path(secret_key_path))
    problem = _check_file(secret_key_path, "Secret key")
    if problem:
        return False, problem

    started = time.monotonic()
    ok, msg = _run_interactive(
        "minisign",
        ["-S", "-x", str(sig_path), "-s", secret_key_path, "-m", str(input_path)],
        [(r"[Pp]assword:", passphrase)],
        f"Signature created: {sig_path}",
        timeout=effective,
        eof_success_file=sig_path,
    )
    if ok:
        problem = _output_problem(sig_path, "minisign")
        if problem:
            return False, problem
        return True, _report(
            f"Signature created: {sig_path}",
            [
                ("tool", "minisign"),
                ("file", f"{input_path} - {_size_label(input_path)}"),
                ("signature", f"{sig_path} - {_size_label(sig_path)}"),
                ("secret key", secret_key_path),
                ("duration", f"{time.monotonic() - started:.2f} s"),
            ],
        )
    return False, msg


def minisign_verify_file(
    input_path: Path,
    sig_path: Path,
    pub_key_path: str | None = None,
    *,
    timeout: int | None = None,
) -> tuple[bool, str]:
    """Verify a minisign signature against the file and public key."""
    effective = timeout or DEFAULT_CMD_TIMEOUT
    input_path = resolve_path(input_path)
    sig_path = resolve_path(sig_path)
    if not pub_key_path or not pub_key_path.strip():
        pub_key_path = str(Path.home() / ".minisign" / "minisign.pub")
    pub_key_path = str(resolve_path(pub_key_path))
    for path, label in (
        (input_path, "Input"),
        (sig_path, "Signature"),
        (pub_key_path, "Public key"),
    ):
        problem = _check_file(path, label)
        if problem:
            return False, problem

    cmd = ["minisign", "-V", "-x", str(sig_path), "-p", pub_key_path, "-m", str(input_path)]
    code, _, err = run_cmd(cmd, timeout=effective)
    if code == 0:
        return True, _report(
            "Signature is valid",
            [
                ("tool", "minisign"),
                ("file", f"{input_path} - {_size_label(input_path)}"),
                ("signature", str(sig_path)),
                ("public key", pub_key_path),
            ],
        )
    return False, _safe_message(err) or "Signature verification failed"


def mat2_clean_file(input_path: Path, *, timeout: int | None = None) -> tuple[bool, str]:
    """Strip metadata; mat2 writes <stem>.cleaned<suffix> next to the input."""
    effective = timeout or DEFAULT_CMD_TIMEOUT
    input_path = resolve_path(input_path)
    problem = _check_file(input_path, "Input")
    if problem:
        return False, problem
    cleaned_path = input_path.with_name(f"{input_path.stem}.cleaned{input_path.suffix}")
    problem = _guard_output(cleaned_path)
    if problem:
        return False, problem
    try:
        before = input_path.stat().st_size
    except OSError:
        before = None
    started = time.monotonic()
    code, out, err = run_cmd(["mat2", "--", str(input_path)], timeout=effective)
    if code != 0:
        return False, _safe_message(err) or "Failed to clean metadata"
    if not cleaned_path.is_file():
        return False, f"Cleaned file not found: {cleaned_path}"
    problem = _output_problem(cleaned_path, "mat2")
    if problem:
        return False, problem
    _chmod_private(cleaned_path)
    after = cleaned_path.stat().st_size
    notes = [line.strip() for line in (out + err).splitlines() if line.strip()]
    return True, _report(
        f"Metadata cleaned. Created: {cleaned_path}",
        [
            ("tool", "mat2"),
            ("input", str(input_path)),
            ("output", str(cleaned_path)),
            ("bytes before", str(before) if before is not None else "unknown"),
            ("bytes after", str(after)),
            ("duration", f"{time.monotonic() - started:.2f} s"),
            ("tool output", " | ".join(notes[:4]) if notes else "no details reported by mat2"),
        ],
    )


def rhash_generate_hash(
    input_path: Path, algorithm: str, *, timeout: int | None = None
) -> tuple[bool, str]:
    """Write a .sha512 or .blake3 hash file next to the input."""
    effective = timeout or DEFAULT_CMD_TIMEOUT
    if algorithm not in _HASH_ALGORITHMS:
        return False, f"Unsupported hash algorithm: {algorithm} (use sha512 or blake3)"
    input_path = resolve_path(input_path)
    problem = _check_file(input_path, "Input")
    if problem:
        return False, problem

    output_path = input_path.with_suffix(f"{input_path.suffix}.{algorithm}")
    problem = _guard_output(output_path)
    if problem:
        return False, problem
    output_path = resolve_path(output_path)
    cmd = ["rhash", f"--{algorithm}", "-o", str(output_path), "--", str(input_path)]
    started = time.monotonic()
    code, _, err = run_cmd(cmd, timeout=effective)
    if code == 0:
        problem = _output_problem(output_path, "rhash")
        if problem:
            return False, problem
        digest = "digest written to hash file"
        try:
            contents = output_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            contents = ""
        digest = _extract_hex_digest(contents) or digest
        return True, _report(
            f"Hash generated and saved to: {output_path}",
            [
                ("tool", "rhash"),
                ("Algorithm", algorithm),
                ("input", f"{input_path} - {_size_label(input_path)}"),
                ("hash file", str(output_path)),
                ("digest", digest),
                ("duration", f"{time.monotonic() - started:.2f} s"),
            ],
        )
    return False, _safe_message(err) or "Failed to generate hash"


def rhash_verify_hash(
    hash_file_path: Path, target_file_path: Path, *, timeout: int | None = None
) -> tuple[bool, str]:
    """Verify that a target file matches the digest stored in a hash file."""
    effective = timeout or DEFAULT_CMD_TIMEOUT
    hash_file_path = resolve_path(hash_file_path)
    target_file_path = resolve_path(target_file_path)
    algo = _get_algorithm_from_extension(hash_file_path)
    if not algo:
        return False, f"Unsupported hash file extension: {hash_file_path.suffix}"
    for path, label in (
        (hash_file_path, "Hash"),
        (target_file_path, "Target"),
    ):
        problem = _check_file(path, label)
        if problem:
            return False, problem

    cmd = ["rhash", f"--{algo}", "--", str(target_file_path)]
    code, out, err = run_cmd(cmd, timeout=effective)
    if code != 0:
        return False, _safe_message(err) or "Failed to compute hash of target file"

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

    rows = [
        ("tool", "rhash"),
        ("Algorithm", algo),
        ("target", f"{target_file_path} - {_size_label(target_file_path)}"),
        ("hash file", str(hash_file_path)),
        ("expected", expected_hash),
        ("computed", computed_hash),
    ]
    if computed_hash == expected_hash:
        return True, _report("Hash matches successfully", rows)
    return False, _report("Hash mismatch: file does not match the recorded hash", rows)


def croc_send(
    path: Path, overwrite: bool = False, *, timeout: int | None = None
) -> tuple[bool, str]:
    """Send a file or folder; overwriting on the receiver is opt-in."""
    effective = timeout or CROC_TIMEOUT
    path = resolve_path(path)
    if not path.exists():
        return False, f"Input path not found: {path}"
    if not (path.is_file() or path.is_dir()):
        return False, f"Input path is not a file or directory: {path}"
    if not os.access(path, os.R_OK):
        return False, f"Input path is not readable: {path}"
    cmd = ["croc", "--yes"]
    if overwrite:
        cmd.append("--overwrite")
    cmd.extend(["send", "--", str(path)])

    started = time.monotonic()
    code, out, err = run_cmd(cmd, timeout=effective)
    combined = out + err
    if code == 0:
        match = re.search(r"Code is:\s*(\S+)", combined)
        candidate = sanitize_control(match.group(1), limit=64) if match else ""
        headline = (
            f"Receive code: {candidate}"
            if is_valid_croc_code(candidate)
            else "Sent (code not found in output)"
        )
        return True, _report(
            headline,
            [
                ("tool", "croc"),
                ("item", f"{path} - {_size_label(path)}"),
                ("overwrite", "allowed on receiver" if overwrite else "not allowed"),
                ("duration", f"{time.monotonic() - started:.2f} s"),
            ],
        )
    return False, _safe_message(err)


def croc_receive(
    code: str,
    overwrite: bool = False,
    destination: Path | None = None,
    *,
    timeout: int | None = None,
) -> tuple[bool, str]:
    """Receive a file by croc code into an existing directory."""
    effective = timeout or CROC_TIMEOUT
    if not is_valid_croc_code(code):
        return False, "Invalid croc code: use 3-64 letters, digits or single hyphens"
    cmd = ["croc", "--yes"]
    if overwrite:
        cmd.append("--overwrite")
    if destination is not None:
        destination = resolve_path(destination)
        if not destination.exists():
            return False, f"Destination directory not found: {destination}"
        if not destination.is_dir():
            return False, f"Destination is not a directory: {destination}"
        cmd.extend(["--out", str(destination)])
    cmd.append(code)

    started = time.monotonic()
    result, _, err = run_cmd(cmd, timeout=effective)
    if result == 0:
        return True, _report(
            "Received successfully",
            [
                ("tool", "croc"),
                ("code", code),
                ("overwrite", "allowed" if overwrite else "not allowed"),
                ("duration", f"{time.monotonic() - started:.2f} s"),
            ],
        )
    return False, _safe_message(err)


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
