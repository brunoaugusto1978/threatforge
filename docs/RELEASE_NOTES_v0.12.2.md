# ThreatForge Community v0.12.2 — Signed Webhooks

## Changes

- Signed webhooks per customer, with retries, delivery history, test and resend.
  See [`WEBHOOKS.md`](WEBHOOKS.md).
- Encrypted vault for secrets typed in the interface. The master key stays in a
  file outside the database.
- New `webhook-worker` service in `docker-compose.yml`.
- Page analyses and takedown checks record where they were made from
  (`THREATFORGE_COLLECTION_ORIGIN`), and checks also record redirects.
- Portuguese takedown notices now list the evidence in Portuguese.

## Upgrade

1. Back up the database.
2. Create the vault key and set `THREATFORGE_VAULT_KEY_HOST_FILE`. Without it,
   everything else works and webhooks stay unavailable.
3. Rebuild, run `alembic upgrade head` (migration `20261229_01_vault`) and
   confirm that `/health` reports `0.12.2`.

Enterprise 0.12.1 is compatible. No license is needed for webhooks.
