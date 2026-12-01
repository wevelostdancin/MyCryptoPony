"""Command wrappers (temporary skeleton; replaced by the commands agent)."""

from __future__ import annotations

from pathlib import Path
from typing import NamedTuple

DEFAULT_CMD_TIMEOUT = 300
TOOLS = ("age", "minisign", "mat2", "rhash", "croc")


class ToolStatus(NamedTuple):
    name: str
    path: str | None
    hint: str


def check_tools() -> list[ToolStatus]:
    return []


def run_cmd(
    cmd: list[str],
    input_data: bytes | None = None,
    timeout: int = DEFAULT_CMD_TIMEOUT,
) -> tuple[int, str, str]:
    return 1, "", "not implemented"


def age_encrypt_file(
    input_path: Path,
    output_path: Path | None = None,
    passphrase: str | None = None,
    recipient: str | None = None,
) -> tuple[bool, str]:
    return False, "not implemented"


def age_decrypt_file(
    input_path: Path,
    output_path: Path | None = None,
    passphrase: str | None = None,
    identity: Path | None = None,
) -> tuple[bool, str]:
    return False, "not implemented"


def minisign_sign_file(
    input_path: Path,
    sig_path: Path | None = None,
    secret_key_path: str | None = None,
    passphrase: str = "",
) -> tuple[bool, str]:
    return False, "not implemented"


def minisign_verify_file(
    input_path: Path,
    sig_path: Path,
    pub_key_path: str | None = None,
) -> tuple[bool, str]:
    return False, "not implemented"


def mat2_clean_file(input_path: Path) -> tuple[bool, str]:
    return False, "not implemented"


def rhash_generate_hash(input_path: Path, algorithm: str) -> tuple[bool, str]:
    return False, "not implemented"


def rhash_verify_hash(hash_file_path: Path, target_file_path: Path) -> tuple[bool, str]:
    return False, "not implemented"


def croc_send(path: Path, overwrite: bool = False) -> tuple[bool, str]:
    return False, "not implemented"


def croc_receive(code: str, overwrite: bool = False) -> tuple[bool, str]:
    return False, "not implemented"


def _extract_hex_digest(text: str) -> str | None:
    return None


def _get_algorithm_from_extension(hash_file_path: Path) -> str | None:
    return None
