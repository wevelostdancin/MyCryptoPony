# Security Policy

## Supported versions

Security fixes are applied to the latest commit on `main` only. There are no released versions with separate support windows.

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories for this repository ("Report a vulnerability"). Do not open a public issue for an exploit or a leak.

Include:

- the affected action (Encrypt, Decrypt, Sign, Verify, Hash Gen, Hash Verify, Clean, Send, Receive),
- the command that was run and the observed behaviour,
- tool versions and OS version,
- whether real keys, passphrases or files were exposed.

## What this project does and does not protect

- Passphrases go to age/minisign through pexpect, not command-line arguments.
- External commands use argument lists, never a shell.
- croc receive does not overwrite files unless `croc_overwrite` is explicitly enabled.
- The app does not implement cryptography; it trusts the five external tools and cannot protect against a vulnerability in them.

Treat private keys (`key.txt`, `~/.minisign/minisign.key`) as secrets: never commit them, paste them into an issue, or store them in the config file. Encrypted artifacts and signatures are ignored by git.

## Response

You should get an acknowledgement within a week. If a secret has leaked, rotate it first; cleaning history comes second.
