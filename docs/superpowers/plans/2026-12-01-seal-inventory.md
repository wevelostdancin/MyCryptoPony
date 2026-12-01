# Implementation plan — v2 Seal/Inventory

Spec: `docs/superpowers/specs/2026-12-01-seal-inventory-design.md`

## Files
Lead owns all files (no delegation in v2).
- New: `src/mycryptopony/inventory.py`, `src/mycryptopony/seal.py`, `src/mycryptopony/ui/seal.py`, `tests/test_inventory.py`, `tests/test_seal.py`, `docs/threat-model.md`.
- Modified: `config.py`, `__init__.py` (CLI flags), `ui/crypto.py` (HNDL warning), `ui/base.py` (record after success), `ui/main_screen.py` (two extra actions), `tests/test_ui.py`, `tests/test_forms.py` if needed, README, CHANGELOG.

## Tasks
1. Spec/plan commit.
2. Inventory: RED tests for report parsing, append/load, secret-free key id, JSON output; then GREEN.
3. HNDL: config field, Encrypt screen warning and test.
4. Seal: RED tests for manifest/sign/encrypt ordering, safe extraction, signature mismatch, hash mismatch; then GREEN with mocked command wrappers.
5. UI: Seal/Unseal screens, main-menu shortcuts s/u, tests for mount and validation.
6. Docs: threat model, README, CHANGELOG.
7. Full gate, commit, push.

## Definition of done
All agreed A/B behaviour works, no secret is written to inventory, `make check` green, public repo updated.
