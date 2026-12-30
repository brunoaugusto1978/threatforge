# ThreatForge Community v0.17.0 — Leaked Password Protection

## Security

- Passwords in imported JSON were stored in clear when they were inside nested fields or
  named `pass` or `senha`. They are now removed on import, and at the first start from
  existing findings and cases.
- Leaked passwords were stored as a plain SHA-256, which can be reversed by testing common
  passwords. It is replaced by a reference made with a key that is not in the database.

## Changes

- Breach check with Pwned Passwords (Enterprise). See
  [`LEAKED_PASSWORDS.md`](LEAKED_PASSWORDS.md).
- In the API, `password_sha256` is now `password_ref`.

## Upgrade

1. Back up the database. This backup still contains the old data: delete it, and older
   ones, when they are no longer needed.
2. Install Community and Enterprise 0.17.0 together. Enterprise 0.16.0 rejects this
   version, which disables every licensed feature.
3. Run `alembic upgrade head` (migration `20261231_01_password`) before starting the new
   version, and confirm that `/health` reports `0.17.0`.

The conversion cannot be undone. To return to 0.16.0, restore the backup.
