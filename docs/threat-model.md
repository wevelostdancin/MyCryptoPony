# Threat model — MyCryptoPony

Date: 2026-12-01. Scope: personal tool on one macOS machine. Updated for the hardening wave (commands, seal, config, inventory, doctor, CLI).

## Assets
- Plaintext files before encryption or cleaning.
- age identities, minisign secret keys and passphrases.
- Sealed bundles (.ponyseal.age) and their manifests.
- The local inventory index at ~/.config/mycryptopony/inventory.jsonl and the JSON config next to it.

## Trust boundaries
- External CLI tools (age, minisign, mat2, rhash, croc) are trusted code but untrusted input surfaces. They are invoked via absolute paths, argument lists and a `--` separator where supported — never a shell. Tool versions are not pinned by this app; doctor reports the detected versions.
- File paths and croc codes come from the user. Paths are normalised with `resolve_path()` so no argument can start with `-`; croc codes are validated centrally as code-like tokens, and receive writes into a validated directory via `--out`.
- Passphrases go to age/minisign through pexpect with a short prompt timeout and a separate operation timeout. They are redacted from tool output, never written to reports, notifications or the inventory, and never passed in argv.
- Bundle tar members are checked against a strict allowlist derived from a single validated manifest before extraction; duplicate names are rejected.
- Network exists only through croc. Encryption, decryption and cleaning are fully local.

## What the app protects
- Confidentiality of files encrypted with age (classic X25519/passphrase today), with decrypted output written 0600.
- Authenticity of files signed with minisign, and of sealed bundles via signature plus SHA-256 verification **before** the output file is created. Unseal requires an explicit public key; no silent HOME fallback.
- Integrity of cleaned copies: mat2 writes a separate .cleaned file, the original is never modified, and the cleaned copy is 0600.
- Against argument injection: absolute paths, `--` separators and resolved user paths mean a file named `--help` cannot be interpreted as a flag, and no secret ever appears in argv.
- Against accidental overwrite and symlink attacks: existing outputs (including symlinks) are refused by every wrapper; seal/unseal use O_EXCL|O_NOFOLLOW with 0600.
- Against malicious bundle structure: duplicate tar members, unsafe manifest filenames, out-of-allowlist entries, oversized payloads and unparsable manifests are rejected.
- Against terminal/markup injection: ANSI/control characters are stripped from all visible messages and result panels render user text literally.
- Durability of local state: config writes are atomic (tmp + fsync + os.replace) with 0600/0700; inventory v2 appends are durable and owner-only, carry `status`/`digest`, and record failed operations as well as successful ones.
- Debuggability for agents: `--doctor --json` (with exit 1 on missing tools) and `--inventory --json` (exit 0) expose the same facts as the TUI without starting it; `python -m mycryptopony` is equivalent.

## What it does NOT protect
- **No cancellation**: a running operation cannot be aborted from the TUI; Back/quit are refused while busy and the only bound is the operation timeout.
- **PATH trust**: tools are resolved by name through shutil.which; a compromised PATH or install directory can substitute a binary, and that binary would receive the passphrase over the pty.
- **TOCTOU window for external-tool outputs**: wrappers refuse existing outputs before calling age/rhash/mat2, but the tool creates the file itself, so a local attacker racing between the check and the write is not fully excluded. seal/unseal use O_EXCL|O_NOFOLLOW and are not affected.
- **Library default public key**: minisign_verify_file() still falls back to ~/.minisign/minisign.pub when called without a key; the UI passes config defaults and Unseal requires an explicit key, but direct library callers should pass one.
- **Key substitution / pinning**: the public key passed to Unseal is trusted because the user supplied it. Key pinning and TOFU are on the roadmap, not implemented.
- **No sandbox**: the app does not isolate the external tools or the process from the host account.
- Harvest-now-decrypt-later: X25519 and passphrase-based age are not post-quantum safe. The shelf-life warning is informational; hybrid/PQ recipients are not implemented yet.
- Signer anonymity beyond the ciphertext: sealing hides the signature from outsiders, but file size, timing and recipient metadata remain observable.
- Compromised host or malicious CLI tool: the app cannot defend against a key logger, a compromised macOS account or a tampered binary. Verify installed tools from trusted sources.
- Agent-era provenance: no C2PA, agent identity, SLSA or ML-BOM attestations are produced, and there is no signed third-party audit. A locally generated manifest proves nothing to a verifier that does not trust your key.
- Recipient-side trust: a croc code is a shared secret, not identity. Verify out of band that the expected person sent the file.

## Why Seal/Unseal exists
The eleven standalone actions are correct building blocks but easy to combine incorrectly. Seal performs hash, sign, bundle, encrypt atomically; Unseal decrypts, verifies signature, verifies SHA-256, then writes output. It uses only standard formats (tar, JSON, minisign detached signature, age) and implements no custom cryptography.

## Decision record
PQ keys, ML-DSA, C2PA, signed audit, key pinning and agent attestations were deliberately deferred. They require either a stable upstream PQ path or a real verifier that consumes the artefacts; adding them without one would increase complexity without adding assurance.
