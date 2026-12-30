# ThreatForge Community v0.19.0 — SaaS Foundation

## Changes

- **SaaS mode** (`THREATFORGE_SAAS_MODE`), off by default, for one installation that serves
  several customers over the internet. The database also separates the customers. Read what is
  still missing before opening it to customers: [`SAAS.md`](SAAS.md).
- The Telegram bot token can be typed in the screen and is stored encrypted.

## Security

- With several customers in one installation, an administrator could use the Telegram bot of
  another customer by naming a secret of the server. Existing connections keep working outside
  SaaS mode; review them if you serve several customers.
- A suspended customer now loses access at once, including its API keys and collection.

## Upgrade

Install Community and Enterprise 0.19.0 together: Enterprise 0.18 rejects this version, which
disables every licensed feature. There is no migration, and with the SaaS mode off the database
does not change. Licenses need no reissue. Confirm that `/health` reports `0.19.0`.
