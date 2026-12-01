# MyCryptoPony

<p align="center">
  <img src="logo/logo.PNG" alt="MyCryptoPony logo" width="200">
</p>

[![CI](https://github.com/wevelostdancin/MyCryptoPony/actions/workflows/ci.yml/badge.svg)](https://github.com/wevelostdancin/MyCryptoPony/actions/workflows/ci.yml)
[![CodeQL](https://github.com/wevelostdancin/MyCryptoPony/actions/workflows/codeql.yml/badge.svg)](https://github.com/wevelostdancin/MyCryptoPony/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/wevelostdancin/MyCryptoPony/badge)](https://scorecard.dev/viewer/?uri=github.com/wevelostdancin/MyCryptoPony)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Platform](https://img.shields.io/badge/platform-macOS-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)

A keyboard-first terminal cockpit for personal file cryptography. MyCryptoPony wraps five audited command-line tools in one consistent Textual interface:

| Tool | What the app does with it |
| --- | --- |
| [age](https://github.com/FiloSottile/age) | Encrypt/decrypt files with a passphrase or a recipient/identity key |
| [minisign](https://jedisct1.github.io/minisign/) | Sign files and verify signatures |
| [mat2](https://0xacab.org/jvoisin/mat2) | Strip metadata into a separate `.cleaned` copy |
| [rhash](https://github.com/rhash/RHash) | Generate and verify SHA-512 / BLAKE3 checksum files |
| [croc](https://github.com/schollz/croc) | Send files and receive them with a code phrase |

This is a personal tool for macOS. It does not implement cryptography itself — it delegates to the tools above and keeps them honest about paths, errors and overwrites.

## Features

- Eleven actions behind a single menu: the nine tool wrappers plus Seal and Unseal (atomic sign + hash + bundle + encrypt).
- Always-visible tool status and a `doctor` report that tells you exactly what to install.
- Keyboard-first: digits `1`–`9` open actions, `s`/`u` open Seal/Unseal, `d` opens doctor, `q` quits, `Esc` goes back.
- HNDL hygiene: Encrypt and Seal warn when the requested shelf life outlives classic X25519.
- Local inventory with `mycryptopony --inventory --json` for agents and external verifiers (works without opening the TUI).
- `python -m mycryptopony` is equivalent to the installed `mycryptopony` command, including the diagnostic flags.
- Decrypted, cleaned and unsealed files, sealed bundles, config and inventory are written owner-only (0600; directories 0700).
- Labelled forms with a live progress indicator (spinner and elapsed time) and a persistent, human-readable report after each operation — paths, sizes, digests, croc codes and durations where applicable.
- Passphrases never appear in process arguments.
- Safe defaults: received files are not silently overwritten, and cleaning never touches the original.
- Small JSON config for key paths, default hash algorithm, timeout and croc overwrite policy.

## Requirements

- macOS, Python 3.10+ and [uv](https://docs.astral.sh/uv/).
- The five CLI tools:

      brew install age minisign mat2 rhash croc

## Install and run

    git clone https://github.com/wevelostdancin/MyCryptoPony.git
    cd MyCryptoPony
    uv sync
    uv run mycryptopony
    uv run python -m mycryptopony    # identical entry point

`uv sync` creates a local `.venv` and installs exactly the versions pinned in `uv.lock`. Use `uv add` / `uv remove` for dependency changes; never edit the lock file by hand.

Check your machine before using the app:

    uv run mycryptopony --doctor

Each tool is reported as available or missing together with its detected version and the brew command that fixes it. `uv run mycryptopony --doctor --json` emits the same data as JSON; `--doctor` exits 1 if any tool is missing (an unreadable or invalid config is reported in the output but does not change the exit code). `python -m mycryptopony --doctor` behaves identically. `uv run mycryptopony --inventory --json` prints the local inventory and exits 0 even with no tools installed.

## Configuration

Optional config lives at `~/.config/mycryptopony/config.json` and is created automatically on first launch (`ensure_config`) with 0600 permissions inside a 0700 directory. Writes are atomic (temporary file, fsync, replace), so an interrupted run cannot leave a half-written config:

    {
      "default_secret_key": "",
      "default_public_key": "",
      "hash_algorithm": "sha512",
      "timeout_sec": 300,
      "start_dir": "~",
      "croc_overwrite": false,
      "pq_warning_years": 5,
      "recent_paths": []
    }

Empty key paths fall back to `~/.minisign/minisign.key` and `~/.minisign/minisign.pub`. A corrupt or missing config is ignored in favour of defaults. `timeout_sec` is the operation timeout passed to every external tool wrapper; passphrase prompts use a separate 20-second prompt timeout so a missing prompt fails fast instead of hanging.

### Key pairs

    age-keygen -o key.txt          # private key — keep it secret
    age-keygen -y key.txt          # matching public key
    minisign -G                    # creates ~/.minisign/minisign.key and minisign.pub

## Development

The repository follows the `newproj agent` contract: one gate locally and in CI.

    make check    # lock, ruff, format, mypy, pytest+coverage, bandit, pip-audit, detect-secrets, diff
    make fast     # quick pre-commit cycle
    make fix      # explicit ruff/format autofix

`tests/test_integration.py` exercises real `age`, `minisign`, `mat2` and `rhash` binaries through the public wrappers (pty passphrase prompts, passwordless keys, Seal/Unseal roundtrip, permissions, overwrite and symlink refusal, dash-prefixed paths, duplicate tar members). Each real-tool test is skipped when its binary is not on `PATH`, so CI needs no extra installs; the tests never use the network.

Design documents live in `docs/superpowers/specs/` and plans in `docs/superpowers/plans/`. Read `AGENTS.md` before changing code. Git hooks are installed via `core.hooksPath = .githooks`; after a fresh clone:

    git config core.hooksPath .githooks

Without network access: `SKIP_NETWORK=1 make check` (pip-audit is skipped explicitly).

## Project structure

    src/mycryptopony/
      commands.py      # pure wrappers around the five CLIs
      config.py        # JSON configuration
      doctor.py        # tool availability report
      app.py           # application and bindings
      ui/              # screens grouped by domain
    tests/             # command, config, doctor and UI tests
    scripts/check.sh   # the single local/CI gate
    .github/           # CI, CodeQL, Dependabot, issue and PR templates
    docs/superpowers/  # specs and implementation plans

## Safety notes

- Passphrases are sent to `age` and `minisign` through pexpect, never through command-line arguments, logs, notifications or the inventory. User paths are resolved to absolute paths and `--` separates options from positional paths, so a filename like `--help` cannot become a flag.
- External commands always use argument lists, no shell. Control characters and terminal escapes are stripped from every message, and the result panel renders user text literally (no Textual markup injection).
- Every wrapper checks its inputs, keys and signatures before running a tool and verifies that the promised artifact exists and is non-empty afterwards. No operation reports success for a missing or empty output.
- Existing outputs are refused, including symlinks: nothing is silently overwritten.
- Decrypted, cleaned, unsealed and sealed files are written 0600; config and inventory files are 0600 in 0700 directories.
- `Unseal` requires an explicit public key; there is no silent `~/.minisign/minisign.pub` fallback. Seal/Unseal reject duplicate tar members, unsafe manifest filenames and any entry outside the three known members.
- `croc` receive does not pass `--overwrite` unless you explicitly enable it in config, and writes into a validated destination directory via `--out`.
- Cleaned files are separate copies; the original is never modified.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Changes are expected to keep `make check` green.

## License

MIT — see [LICENSE](LICENSE).

## Acknowledgements

age by Filippo Valsorda; minisign by Frank Denis; mat2 by Julien Voisin; RHash by Aleksey Kravchenko; croc by Zack Scholl; Textual by Textualize.
