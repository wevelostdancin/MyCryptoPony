# Security Policy

## Supported versions

Security fixes are applied to the latest commit on `main` only. There are no released versions with separate support windows.

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories for this repository ("Report a vulnerability"). Do not open a public issue for an exploit or a leak.

Include:

- the affected action (Encrypt, Decrypt, Sign, Verify, Hash Gen, Hash Verify, Clean, Send, Receive, Seal, Unseal),
- the command that was run and the observed behaviour,
- tool versions and OS version,
- whether real keys, passphrases or files were exposed.

## What this project does and does not protect

MyCryptoPony exposes eleven actions: the nine external-tool wrappers (Encrypt, Decrypt, Sign, Verify, Hash Gen, Hash Verify, Clean, Send, Receive) plus atomic Seal and Unseal. It does not implement cryptography itself; it delegates to age, minisign, mat2, rhash and croc and cannot protect against a vulnerability in those tools.

### Guarantees

- Passphrases are sent to age/minisign through pexpect — never in argv, logs, notifications, reports or the inventory.
- External commands use absolute tool paths, argument lists, no shell, and `--` before positional paths; user paths are resolved to absolute paths so a filename like `--help` cannot become an option.
- Every wrapper runs pre-flight checks (inputs, identity/key/signature files must exist and be readable) and post-flight checks (success requires a non-empty artifact on disk). A tool that exits badly or produces no output is reported as a failure.
- Existing outputs are refused, including symlinks; no operation silently overwrites a file.
- Files that can contain plaintext (decrypted, cleaned, unsealed, sealed bundles) are written 0600; config and inventory files are 0600 in 0700 directories.
- User-visible text is sanitised (ANSI/CSI/OSC escapes and control characters removed, length capped) and rendered literally in the result panel — no Textual markup injection.
- Unseal requires an explicit public key; there is no implicit `~/.minisign/minisign.pub` fallback.
- Seal/Unseal reject duplicate tar members, unsafe manifest filenames and any member outside the three known entries; the manifest is validated once and drives both the allowlist and the output name.
- Config writes are atomic (temporary file + fsync + `os.replace`); the config is created on first use with owner-only permissions. Inventory appends are durable, owner-only, schema v2 with `status`/`digest`, and record failures too.
- `mycryptopony --doctor --json` reports tool versions and config state and exits 1 when a tool is missing; `--inventory --json` is read-only and exits 0. `python -m mycryptopony` is an equivalent entry point.

### Residual risks

- **No sandbox**: the app does not isolate the five tools from the host account. A compromised account, keylogger or malicious binary can defeat every guarantee above.
- **No post-quantum protection**: age classic/X25519 and passphrase recipients are vulnerable to harvest-now-decrypt-later. The shelf-life warning is informational; hybrid/PQ recipients are not implemented.
- **No signed audit or attestation**: manifests are locally generated JSON with a local minisign signature. There is no C2PA, SLSA, ML-BOM or third-party audit, and no public-key pinning yet (roadmap).
- **Local key trust**: a public key is trusted because the user supplied it. If the key itself is substituted, Unseal will faithfully verify the wrong signer.
- **Network trust**: croc codes are shared secrets, not identities. Verify out of band that the expected party sent a file.

Treat private keys (`key.txt`, `~/.minisign/minisign.key`) as secrets: never commit them, paste them into an issue, or store them in the config file. Encrypted artifacts and signatures are ignored by git.

## Response

You should get an acknowledgement within a week. If a secret has leaked, rotate it first; cleaning history comes second.
