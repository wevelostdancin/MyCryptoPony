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
- Issue/PR templates, contributing, security and code-of-conduct policies.

### Changed

- Code split into `commands`, `config`, `doctor`, `app` and domain UI modules.
- mat2 now reports the real `name.cleaned.ext` output path; croc receive no longer overwrites by default.
- pexpect and subprocess error paths return actionable hints instead of raw exceptions.

## [0.1.0] - initial release

- TUI wrapper around age, minisign, mat2, rhash and croc with unit tests.
