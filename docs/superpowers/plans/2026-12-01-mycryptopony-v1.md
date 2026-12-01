# Implementation plan — MyCryptoPony v1

Spec: `docs/superpowers/specs/2026-12-01-mycryptopony-v1-design.md`
Execution: two isolated git worktrees with disjoint write scopes, integrated by the lead.

## File map and ownership

Lead (main tree): `pyproject.toml`, `scripts/check.sh`, `README.md`, `AGENTS.md`, `src/mycryptopony/__init__.py`, docs/GitHub templates, repository settings, final review.
Agent **commands** (worktree `.worktrees/commands`): `src/mycryptopony/commands.py`, `src/mycryptopony/config.py`, `src/mycryptopony/doctor.py`, `tests/test_commands.py`, `tests/test_config.py`, `tests/test_doctor.py`.
Agent **ui** (worktree `.worktrees/ui`): `src/mycryptopony/app.py`, `src/mycryptopony/ui/**`, `tests/test_ui.py`, `tests/conftest.py`.

Neither agent edits `pyproject.toml`, `scripts/check.sh`, README or GitHub files. New runtime dependencies must be reported to the lead; prefer stdlib.

## Exact command-layer API (contract for both agents)

`commands.py` exports:
- `DEFAULT_CMD_TIMEOUT = 300`, `TOOLS = ("age","minisign","mat2","rhash","croc")`
- `class ToolStatus(NamedTuple): name: str; path: str | None; hint: str`
- `check_tools() -> list[ToolStatus]`
- `run_cmd(cmd: list[str], input_data: bytes | None = None, timeout: int = DEFAULT_CMD_TIMEOUT) -> tuple[int, str, str]`
- `age_encrypt_file(input_path, output_path=None, passphrase=None, recipient=None) -> tuple[bool, str]`
- `age_decrypt_file(input_path, output_path=None, passphrase=None, identity=None) -> tuple[bool, str]`
- `minisign_sign_file(input_path, sig_path=None, secret_key_path=None, passphrase="") -> tuple[bool, str]`
- `minisign_verify_file(input_path, sig_path, pub_key_path=None) -> tuple[bool, str]`
- `mat2_clean_file(input_path) -> tuple[bool, str]`
- `rhash_generate_hash(input_path, algorithm) -> tuple[bool, str]`
- `rhash_verify_hash(hash_file_path, target_file_path) -> tuple[bool, str]`
- `croc_send(path, overwrite: bool = False) -> tuple[bool, str]`
- `croc_receive(code, overwrite: bool = False) -> tuple[bool, str]`
- `_extract_hex_digest(text) -> str | None`, `_get_algorithm_from_extension(path) -> str | None`

`config.py` exports `Config` dataclass, `config_path()`, `load_config()`, `save_config(config)`, `add_recent_path(config, path)`.
`doctor.py` exports `doctor_report() -> str` using `check_tools()`.

`app.py` exports `MyCryptoPonyApp` with `BINDINGS = [("d","doctor","Doctor"), ("q","quit","Quit")]`, `on_mount` pushing `MainScreen`, and `action_doctor`. `ui/base.py` exports `BaseFormScreen`, `PathInput`, `FilePickerModal`, `ResultPanel`. Screens import only from `mycryptopony.commands`, `mycryptopony.config` and `mycryptopony.ui.base`.

## Tasks

1. **Baseline (lead):** commit spec and plan; create worktrees with `git worktree add -b agent/commands .worktrees/commands` and `agent/ui`.
2. **Commands (agent):** RED tests for missing-tool pexpect errors, mat2 path, croc overwrite default, `run_cmd` OSError; then GREEN implementations; config and doctor with tests. Commit on `agent/commands`.
3. **UI (agent):** build App + base widgets + nine screens + doctor screen with the modern CSS contract; UI smoke tests via `run_test()` for mount, each screen open/close, doctor and digits 1-9. Commit on `agent/ui`.
4. **Integration (lead):** copy disjoint files into main tree; switch `check.sh` to `src` layout and coverage source; update `pyproject.toml` scripts to `mycryptopony:main` and dependency bounds; write English README, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, CHANGELOG, issue/PR templates; set GitHub description/topics/homepage.
5. **Verification (lead):** run `make check`, fix integration failures, raise coverage gate in two steps (60 then 80 as screens are covered), review final diff, commit and push to `origin/main`.

## Definition of done
All acceptance criteria in the spec are met; `make check` is green on the integrated tree; the public GitHub repository contains the new docs and metadata.
