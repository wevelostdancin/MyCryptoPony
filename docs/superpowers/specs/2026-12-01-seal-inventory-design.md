# MyCryptoPony v2 — Seal/Unseal and crypto inventory

Date: 2026-12-01
Status: approved by owner ("делай A,B") on top of the v1 spec.

## Scope
Implement only the two agreed blocks:
A. Honest HNDL hygiene: shelf-life warning in Encrypt, a local inventory index and a short threat model document.
B. Seal/Unseal: one atomic operation that hashes, signs, bundles and encrypts; Unseal reverses it with verification.

Explicitly out of scope for v2: PQ key generation, ML-DSA, C2PA, agent identity, SBOM/ML-BOM, migration. They need a real verifier or a stable upstream PQ path first.

## A1 — HNDL indicator
- Config gains `pq_warning_years: int = 5`.
- EncryptScreen gains a "Data shelf life (years)" field initialised from config. When the value is at or above the threshold, a live warning explains that X25519 recipients and passphrase-based age are not post-quantum safe and suggests a hybrid/PQ recipient when available.
- The warning is informational; it never blocks encryption.

## A2 — Inventory
- New stdlib-only module `inventory.py`: records appended to `~/.config/mycryptopony/inventory.jsonl`.
- A record holds operation, tool, input/output paths, algorithm/method, key identifier, timestamp and the report headline. Key identifiers store only a safe prefix or the literal "passphrase" — never a secret.
- Records are derived from the structured v1 reports by parsing labelled rows; no screen changes are needed for recording.
- Inventory is a local index, not a source of truth: files are authoritative.
- `mycryptopony --inventory --json` prints the records for agents/external verifiers.

## B — Seal/Unseal
Bundle format (version 1), built from standard formats only:
1. Compute SHA-256 of the payload and write `manifest.json` (version, timestamp, filename, size, sha256, shelf life).
2. Sign the manifest with minisign (detached `.minisig`).
3. Pack `payload/<name>`, `manifest.json` and `manifest.json.minisig` into an uncompressed tar.
4. Encrypt the tar with age (passphrase or recipient) into `<name>.ponyseal.age`.
5. Remove the plaintext intermediate tar only after encryption succeeds.
Unseal decrypts to a temporary directory, validates member names against an allowlist, verifies the minisign signature and the SHA-256 of the payload, then writes the output file. Original files are never modified.

Two new screens (Seal, Unseal) are reachable from the main menu via `s`/`u` shortcuts and buttons; digits 1-9 keep their meaning. Reports follow the v1 multi-line format and include payload, bundle, digest, signature status and verification steps.

## Testing and acceptance
- TDD for inventory parsing, safe tar extraction, signature/hash verification and report generation.
- `make check` green with the 80% gate; CI green on push.
- Threat model committed under `docs/`.
