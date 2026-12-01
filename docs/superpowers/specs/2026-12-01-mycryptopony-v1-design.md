# MyCryptoPony v1 — design spec

Date: 2026-12-01
Status: approved in chat by the owner; personal tool on macOS.

## Context
MyCryptoPony is a single-user terminal UI that wraps five audited CLI tools: age, minisign, mat2, rhash and croc. It currently lives in one 869-line module. The owner confirmed this is a personal macOS tool, not a product for other users or operating systems.

## Goals
1. Keep all nine existing operations: Encrypt, Decrypt, Sign, Verify, Hash Gen, Hash Verify, Clean, Send, Receive.
2. Make every operation safe by default: no silent overwrite of received files, explicit missing-tool hints, no unhandled OS errors.
3. Split the module into small units with testable boundaries: command wrappers, configuration, doctor, UI screens.
4. Modernise the TUI: clear visual hierarchy, keyboard-first navigation, visible tool status, labelled forms, result feedback, sensible file-picker root.
5. Turn the GitHub repository into a conventional open-source project while keeping the code personal and focused.

## Non-goals
No new crypto tools, no plugins, no in-app key generation or key store, no batch queue, no cloud/telemetry, no web UI, no themes/i18n, no self-hosted croc relay, no PyPI publishing.

## Architecture
`src/mycryptopony/`
- `commands.py` — pure wrappers around the five CLIs; no Textual imports; returns `(bool, str)` as today; owns timeouts, pexpect handling, path rules and error hints.
- `config.py` — stdlib JSON config at `~/.config/mycryptopony/config.json`; fields: default_secret_key, default_public_key, hash_algorithm, timeout_sec, start_dir, croc_overwrite, recent_paths. Corrupt or absent file means defaults.
- `doctor.py` — `shutil.which` status for all five tools plus brew install hints.
- `app.py` — App, bindings, CSS, composition root.
- `ui/` — screens grouped by domain: base, main, crypto, signing, hashing, privacy, transfer, doctor.
- `__init__.py` — exports `main()`; `--doctor` prints a plain-text report and exits.

Interfaces are defined in the implementation plan. Command wrappers keep their public signatures; only croc gains an optional `overwrite` flag.

## Data flow
User input -> screen validation -> `asyncio.to_thread(command_wrapper, ...)` -> `(bool, str)` -> persistent result panel inside the screen + notification. Config is loaded once at App mount and saved when paths/options change. Doctor is available at startup via `d` and via CLI.

## Error handling and safety
- `run_cmd` catches `FileNotFoundError`, other `OSError` and `TimeoutExpired`, returning a message with an install hint where applicable.
- pexpect paths catch `ExceptionPexpect` (not `FileNotFoundError`) and always call `child.close()` in `finally`.
- mat2 result path is `<stem>.cleaned<suffix>`, verified after the command; tests assert this real behaviour.
- croc receive does not pass `--overwrite` by default; code input is validated as a croc-style code; overwrite requires explicit opt-in in config.
- Logged/shown diagnostics never contain passphrases.

## UI design
Dark terminal cockpit with one accent colour, always-visible tool status strip, sidebar menu with nine actions and short descriptions, preview panel describing the selected action, labelled form rows with helper text and Browse buttons, a result panel that keeps the last outcome, digits 1-9 for menu actions, `d` for doctor, `q` to quit, Esc to go back. File picker starts at `~` with Home / Volumes / Root shortcuts; manual path input remains available.

## Testing
TDD for every behaviour change. Command-layer tests with mocks; config tests with tmp_path; UI smoke tests with Textual `run_test()` covering mount, navigation to every screen and doctor. Coverage gate rises from 45 to 60 in phase 1 and to 80 once all screens have smoke tests. CI (single job `check`) and git hooks stay the only quality gate.

## GitHub / open-source conventions
English README with badges, features, install, usage, doctor, development, project structure, safety notes, contributing links and license. Add CONTRIBUTING.md, CODE_OF_CONDUCT.md, SECURITY.md, CHANGELOG.md, issue templates (bug report, feature request), pull request template, Dependabot and CodeQL already present. Repository description, topics and homepage set via `gh repo edit`. Branch protection and required `check` status check are documented; settings that require manual UI clicks are reported to the owner.

## Acceptance criteria
- All nine operations still work and are covered by tests.
- `make check` green: lock, ruff, format, mypy, pytest+coverage, bandit, pip-audit, detect-secrets, diff check.
- `uv run mycryptopony --doctor` prints the five tools with install hints.
- Every screen can be opened and closed in a Textual `run_test()` smoke test.
- Documentation and GitHub metadata match the public repository.
