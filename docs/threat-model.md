# Threat model — MyCryptoPony

Date: 2026-12-01. Scope: personal tool on one macOS machine.

## Assets
- Plaintext files before encryption or cleaning.
- age identities, minisign secret keys and passphrases.
- Sealed bundles (.ponyseal.age) and their manifests.
- The local inventory index at ~/.config/mycryptopony/inventory.jsonl.

## Trust boundaries
- External CLI tools (age, minisign, mat2, rhash, croc) are trusted code but untrusted input surfaces. They are invoked with argument lists, never a shell. Tool versions are not pinned by this app.
- File paths and croc codes come from the user. Paths are passed as arguments; croc codes are validated as code-like tokens before use. Bundle tar members are checked against a strict allowlist before extraction.
- Passphrases go to age/minisign through pexpect, never through argv. They are never written to reports, notifications or the inventory.
- Network exists only through croc. Encryption, decryption and cleaning are fully local.

## What the app protects
- Confidentiality of files encrypted with age (classic X25519/passphrase today).
- Authenticity of files signed with minisign, and of sealed bundles via signature plus SHA-256 verification before output is written.
- Integrity of cleaned copies: mat2 writes a separate .cleaned file, the original is never modified.
- Against accidental overwrite: croc receive and Unseal refuse to replace an existing output by default.

## What it does NOT protect
- Harvest-now-decrypt-later: X25519 and passphrase-based age are not post-quantum safe. The shelf-life warning is informational; hybrid/PQ recipients are not implemented yet.
- Signer anonymity beyond the ciphertext: sealing hides the signature from outsiders, but file size, timing and recipient metadata remain observable.
- Compromised host or malicious CLI tool: the app cannot defend against a key logger, a compromised macOS account or a tampered binary. Verify installed tools from trusted sources.
- Agent-era provenance: no C2PA, agent identity, SLSA or ML-BOM attestations are produced. A locally generated manifest proves nothing to a verifier that does not trust your key.
- Recipient-side trust: a croc code is a shared secret, not identity. Verify out of band that the expected person sent the file.

## Why Seal/Unseal exists
The nine standalone actions are correct building blocks but easy to combine incorrectly. Seal performs hash, sign, bundle, encrypt atomically; Unseal decrypts, verifies signature, verifies SHA-256, then writes output. It uses only standard formats (tar, JSON, minisign detached signature, age) and implements no custom cryptography.

## Decision record
PQ keys, ML-DSA, C2PA and agent attestations were deliberately deferred. They require either a stable upstream PQ path or a real verifier that consumes the artefacts; adding them without one would increase complexity without adding assurance.
