# Changelog

All notable changes to this project are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- uv-managed environment with a committed `uv.lock`, quality gate, git hooks, CI, CodeQL and Dependabot.
- `--doctor` report for tool availability and install hints.
- JSON configuration for key paths, hash algorithm, timeout, start directory and croc overwrite policy.
- Keyboard-first Textual interface with tool status, preview panel, labelled forms and persistent result panel.
- Human-readable per-operation reports (paths, sizes, digests, croc codes, durations) and a live spinner with elapsed time while a command runs.
- `Seal`/`Unseal` atomic sign+hash+bundle+encrypt workflow with signature and SHA-256 verification before restore.
- Local JSONL inventory with machine-readable `--inventory --json` output and a shelf-life/HNDL warning in Encrypt and Seal.
- Documented threat model in `docs/threat-model.md`.
- Real-tool integration tests in `tests/test_integration.py` (skip when the binary is absent; no network).
- Issue/PR templates, contributing, security and code-of-conduct policies.

### Changed

- Code split into `commands`, `config`, `doctor`, `app` and domain UI modules.
- mat2 now reports the real `name.cleaned.ext` output path; croc receive no longer overwrites by default.
- pexpect and subprocess error paths return actionable hints instead of raw exceptions.

### Fixed

- P0: interactive children are waited on before reading `exitstatus`; signals, missing prompts and empty outputs are failures, never fake success.
- P0: passphrase prompts use a separate 20 s timeout; passwordless minisign keys succeed and wrong passwords return short, sanitised failures with no escape sequences or pexpect internals.
- P0: pre-flight validation of inputs, identities, keys, signatures and recipients before any external tool runs; post-flight checks that every promised artifact exists and is non-empty.
- P0: age encrypt/decrypt, mat2, rhash, Seal and Unseal refuse to overwrite existing outputs or symlinks.
- P0: decrypted, cleaned, sealed and unsealed files are written 0600; config and inventory files are 0600 in 0700 directories.
- P0: user paths are resolved to absolute paths and `--` separates options from positional paths, so dash-prefixed filenames cannot become flags; no secret reaches argv.
- P0: Seal/Unseal reject duplicate tar members, unsafe manifest filenames and out-of-allowlist entries; the manifest is parsed and validated once.
- P0: Unseal requires an explicit public key — no silent `~/.minisign/minisign.pub` fallback.
- P1: config writes are atomic (temporary file, fsync, `os.replace`), created on first use via `ensure_config()`.
- P1: inventory schema v2 with `status` and `digest`, tolerant loading and durable 0600 append; failed operations are recorded too.
- P1: CLI accepts `--json` with `--doctor`/`--inventory`, `--doctor` exits 1 when a tool or config check fails, and `python -m mycryptopony` works.
- P1: terminal escapes and control characters are stripped from all messages; result panels render user text literally (no Textual markup injection).
- P1: `croc_receive` passes `--out` to a validated destination directory and uses a long operation timeout; croc codes are validated centrally.

## [0.1.0] - initial release

- TUI wrapper around age, minisign, mat2, rhash and croc with unit tests.
