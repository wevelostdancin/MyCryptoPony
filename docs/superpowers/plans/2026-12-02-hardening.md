# Hardening plan — 2026-12-02 (audit remediation)

Status: approved by owner ("делай... заплатку всех дыр"). Owner of all files: lead.
Work is split into isolated worktrees (AGENTS.md rule); integration is done by the lead in the main tree.

## Invariants (must hold after every change)
- No secret is ever passed in argv, logged, rendered, or returned in a message/report.
- Every operation reports success only if its artifact exists and is non-empty (post-flight).
- No silent overwrite: existing outputs are refused.
- Outputs that contain plaintext are created 0600; config/inventory dirs are 0700, files 0600.
- User-controlled text never reaches Textual markup or the terminal as raw escape sequences.
- External tools are invoked with absolute paths, argument lists, a "--" separator where the tool supports it, and a short prompt timeout separate from the operation timeout.
- No behavior change without a test (unit or real-tool integration).

## Fix list by module

### commands.py (worker: commands)
1. _run_interactive: after expect(EOF) call child.wait() before reading exitstatus (pexpect leaves it None). Success = exitstatus 0 and signalstatus None.
2. Prompt timeout: PROMPT_TIMEOUT = 20 for expect(prompt); operation timeout for final EOF. Distinct messages for EOF-before-prompt ("tool did not ask for a passphrase") vs TIMEOUT.
3. Never return raw pty buffer: sanitize (ANSI/CSI/OSC stripped, control chars removed, secrets redacted) and cap at 2000 chars.
4. Pre-flight for every wrapper: input exists / is file (or dir for croc send), identity/key/sig/hash files exist and are readable.
5. Overwrite guard for age encrypt/decrypt, rhash, mat2 output: refuse if exists or is symlink.
6. Argument injection: normalize every user path with resolve_path() (expanduser + resolve, non-strict) so no argument starts with "-"; add "--" before positional paths where the tool supports it (verified per tool).
7. Post-flight: verify output exists and size > 0; rhash: read the digest from the hash FILE and put it in the report (rhash -o prints nothing).
8. Permissions: chmod 0600 for decrypt output, mat2 cleaned file; output created by tools is chmod-ed after success.
9. run_cmd: stdin=DEVNULL when no input data; keep timeout; resolve tool via shutil.which to an absolute path; sanitize stderr for user display.
10. minisign: passwordless keys must succeed (EOF while waiting for Password + valid signature => success, exitstatus 0).
11. croc: croc_receive(code, overwrite=False, destination=None, *, timeout=None) passes --out; long croc timeout (default 3600); export single is_valid_croc_code.
12. Wrappers gain keyword-only timeout: int | None = None (effective = timeout or DEFAULT_CMD_TIMEOUT).

### seal.py (worker: seal)
1. Reject duplicate tar member names; parse manifest once, validate dict, version == 1.
2. Validate manifest filename strictly (no separators, not . or .., no NUL/control, <=255) and require member name == payload/<filename>.
3. Do not trust a second manifest: the same parsed object is used for allowlist and output.
4. Output write: O_CREAT|O_EXCL|O_NOFOLLOW, mode 0600, refuse symlink; parent dir created 0700.
5. Stream hashing (64 KiB chunks) in build_manifest/verify_payload; cap extracted payload by manifest size.
6. After unseal chmod 0600; after seal ensure bundle written and non-empty.
7. Unseal requires an explicit public key (no silent HOME fallback in the library API); UI passes config default and reports the resolved path.

### ui/base.py + app.py (worker: uibase)
1. ResultPanel renders literal text (no markup); all notify() calls markup=False or pre-sanitized.
2. _run_submit: disable Submit and Back; clear password inputs in finally; guard NoMatches for popped screens; still record last_result/inventory.
3. action_back: refuse while busy (with explanation).
4. Input.Submitted submits the form.
5. Single on_mount focus via initial_focus_id class attribute (screens set it); screens may override and call super().
6. app.py: ensure_config() on mount; add .warning-hint style; fix .field-label selector for Static; add .hint style.

### config.py / inventory.py / doctor.py / __init__.py (worker: core)
1. config: ensure_config() (creates file with defaults, 0600, dir 0700), atomic save (tmp+fsync+os.replace), save_recent_path(path) capped at 10, load tolerant.
2. inventory: schema_version=2, status ("ok"/"failed"), digest field; tolerant load (ignore unknown keys); atomic append with 0600/fsync; sanitize control chars; record failures too.
3. doctor: versions for all five tools, config path/validity, key-file permission warnings; missing_tools() -> bool.
4. CLI: --json accepted for --doctor/--inventory; --doctor exits 1 if a tool or config check fails; add __main__.py so python -m mycryptopony works; keep --version.

### ui/* screens (worker: screens)
1. resolve_path() for every path field; pass timeout=screen_config(self).timeout_sec.
2. Never .strip() a passphrase; strip only paths/codes.
3. Receive screen: destination PathInput (directory mode) passed to croc_receive.
4. Use commands.is_valid_croc_code; remove local CODE_PATTERN.
5. Seal: shelf-life initialized from config.pq_warning_years; non-numeric -> config value; signing passphrase no longer required client-side (passwordless keys); key paths resolved; encryption timeout passed.
6. Encrypt/Decrypt/Sign/Verify: use resolved paths; pass timeout.

### tests / CI / docs (worker: qa)
1. tests/test_integration.py: skipif missing tools; real pty roundtrips (age -p incl. spaces, wrong passphrase, missing file, passwordless minisign, seal->unseal roundtrip), perms 0600, overwrite refusal, dash-path refusal, duplicate-manifest refusal, markup/ESC sanitization, CLI exit codes/--json.
2. Update unit tests for changed behavior; keep coverage >= 80 (raise if practical).
3. CI: matrix python 3.10 + 3.13 with setup-uv.
4. Docs truth: README (--inventory --json, config creation, timeout, overwrite semantics, 11 actions), CHANGELOG, SECURITY (11 actions, guarantees), threat-model (argv/symlink/dup manifest/perms/audit/agent CLI), CONTRIBUTING.

## Acceptance
- make check green (with network) in the integrated tree.
- New integration tests fail on the old code and pass on the new code.
- mimo review signs off each stage; final mimo acceptance run starts the app itself in a pty and checks every item on this list.
