# ThreatForge Community v0.22.0 — Customer Data

## Changes

- With Enterprise, **export** of everything that belongs to one customer, without passwords, keys or
  tokens, and **deletion** with a waiting time in which it can be canceled.
- With Docker Compose, the `webhook-worker` also uses the evidence volume, to delete the files of a
  customer that left. If you changed the Compose file, add that volume and `EVIDENCE_STORAGE_DIR`.

## Upgrade

Back up the database, install Community and Enterprise 0.22.0 together and run
`alembic upgrade head` (migration `20270104_01_deletion`). Enterprise 0.21 rejects this version,
which disables every licensed feature. Licenses need no reissue. Confirm that `/health` reports
`0.22.0`. From 0.20.0, read also the [notes of 0.21.0](RELEASE_NOTES_v0.21.0.md).
