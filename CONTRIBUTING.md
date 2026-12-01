# Contributing to MyCryptoPony

Thanks for taking the time. This is a personal macOS tool, so contributions are welcome when they make the existing eleven actions (nine tool wrappers plus Seal and Unseal) safer, clearer or easier to maintain.

## Before you start

- Read AGENTS.md, docs/superpowers/specs/ and docs/superpowers/plans/ first.
- Python 3.10+, uv and the five CLI tools (see README). Run `uv sync`.
- Install hooks: `git config core.hooksPath .githooks`.

## Workflow

1. Open an issue before a larger change so the scope is agreed.
2. Use test-driven development: write a failing test, watch it fail, then implement.
3. Keep changes small and surgical. One concern per commit.
4. Run `make check` before opening a pull request. `make fast` is the quicker local loop; `make fix` applies ruff/format explicitly.
5. Commit messages use Conventional Commits style: `fix:`, `feat:`, `docs:`, `chore:`, `test:`.

## Boundaries

We deliberately do not add new crypto tools, plugin systems, key management UI, batch queues, telemetry or web front-ends. If you want one of those, open an issue to discuss it first — most of them are out of scope on purpose.

## Pull requests

- Link the issue, describe what changed and how you verified it.
- Include tests for behaviour changes; keep `make check` green.
- Do not include keys, passphrases, encrypted files or real user data.
- The `check` job is the required status check; CodeQL and Dependabot must also be clean.

## Reporting bugs

Use the bug report template. Include your OS, Python version, tool versions (`age --version` etc.), the exact steps and the message shown in the result panel. Never paste secrets.
