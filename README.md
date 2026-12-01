# MyCryptoPony

<p align="center">
  <img src="logo/logo.PNG" alt="MyCryptoPony Logo" width="200">
</p>

A friendly terminal UI (TUI) that wraps five cryptography and privacy CLI tools — [age](https://github.com/FiloSottile/age), [minisign](https://jedisct1.github.io/minisign/), [mat2](https://0xacab.org/jvoisin/mat2), [rhash](https://github.com/rhash/RHash), and [croc](https://github.com/schollz/croc) — into a single menu.

![Python](https://img.shields.io/badge/python-3.10+-blue)
![Platform](https://img.shields.io/badge/platform-macOS-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)
[![CI](https://github.com/wevelostdancin/MyCryptoPony/actions/workflows/ci.yml/badge.svg)](https://github.com/wevelostdancin/MyCryptoPony/actions/workflows/ci.yml)
[![CodeQL](https://github.com/wevelostdancin/MyCryptoPony/actions/workflows/codeql.yml/badge.svg)](https://github.com/wevelostdancin/MyCryptoPony/actions/workflows/codeql.yml)

## Features

- **Age encryption/decryption** — passphrase or public key, non-blocking password prompts via `pexpect`.
- **Minisign signing/verification** — with the default key path `~/.minisign/`.
- **Metadata cleaning (mat2)** — creates a safe `.cleaned` copy, leaving the original untouched.
- **Hashes (rhash)** — generate/verify SHA-512 or BLAKE3 checksums in standard `.algo` files.
- **Secure transfer (croc)** — send files/folders and get a human-readable receive code.
- **Built-in file browser** — modal directory tree starting at `/`, including `/Volumes/` on macOS.

## Requirements

- Python 3.10+ and [uv](https://docs.astral.sh/uv/) for the managed local environment.
- System tools (macOS/Homebrew):

      brew install age minisign mat2 rhash croc

## Installation

    git clone https://github.com/wevelostdancin/MyCryptoPony.git
    cd MyCryptoPony
    uv sync

`uv sync` creates a local `.venv` and installs pinned dependencies from `uv.lock`.
The lock file is committed — never edit it by hand; use `uv add <pkg>` / `uv remove <pkg>`.

## Usage

    uv run mycryptopony

or run the script directly:

    uv run python mycryptopony.py

Main menu: Encrypt, Decrypt, Sign, Verify, Hash Gen, Hash Verify, Clean, Send, Receive, Exit.
`Tab` / `Shift+Tab` navigate widgets, `Enter` activates, `Esc` closes a modal or goes back.

### Generating an age keypair

    age-keygen -o key.txt          # private key — keep it secret
    age-keygen -y key.txt          # matching public key

Use the public key as the recipient when encrypting and `key.txt` as the identity when decrypting.

### Generating a minisign keypair

    minisign -G                    # prompts for a passphrase

This creates `~/.minisign/minisign.key` (secret) and `~/.minisign/minisign.pub` (shareable).

## Development

The project follows the `newproj agent` contract. One command is the whole local gate, identical to CI:

    make check    # uv lock --check, ruff, format, mypy, pytest+coverage, bandit, pip-audit, detect-secrets, diff --check
    make fast     # quick pre-commit cycle
    make fix      # explicit ruff/format autofix

Add dependencies with `uv add <pkg>`; dev-only tools with `uv add --dev <pkg>`. Both update `pyproject.toml` and `uv.lock`.
Without network access, run `SKIP_NETWORK=1 make check` — `pip-audit` is skipped with a message.

Git hooks are configured via `core.hooksPath = .githooks` (`pre-commit`: fast, `pre-push`: full). After a fresh clone, re-run:

    git config core.hooksPath .githooks

CI runs `make check` on every push and PR; Dependabot updates uv and Actions weekly. CodeQL is configured in `.github/workflows/codeql.yml` and works on this public repository without GitHub Code Security. For a required status check, mark the `check` job as required for `main` in repository settings.

## Project structure

    mycryptopony.py          # application and command wrappers
    tests/test_commands.py   # unit tests (external tools are mocked)
    pyproject.toml           # metadata, dependencies, tool configuration
    uv.lock                  # pinned, reproducible environment
    scripts/check.sh         # single local/CI verification cycle
    .githooks/               # pre-commit and pre-push gates
    .github/                 # CI, Dependabot, CodeQL
    AGENTS.md                # agent development contract
    logo/                    # project logo
    LICENSE                  # MIT

## How it works

- Passwords for `age` and `minisign` go through `pexpect` with list-based arguments (no shell injection, no passwords in `ps aux`) in a background thread, so the TUI stays responsive; every subprocess call has a 5-minute timeout.
- `mat2` writes a `.cleaned` copy; the original is never modified.
- `rhash` uses `-o` to write standard checksum files that the Verify screen can consume directly.
- The file picker starts at `/` so external drives under `/Volumes/` are reachable.

## License

MIT — see [LICENSE](LICENSE).

## Acknowledgements

- [age](https://github.com/FiloSottile/age) by Filippo Valsorda
- [minisign](https://jedisct1.github.io/minisign/) by Frank Denis
- [mat2](https://0xacab.org/jvoisin/mat2) by Julien Voisin
- [RHash](https://github.com/rhash/RHash) by Aleksey Kravchenko
- [croc](https://github.com/schollz/croc) by Zack Scholl
- [Textual](https://github.com/Textualize/textual) by Textualize
