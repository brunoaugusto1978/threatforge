# ThreatForge Community v0.21.0 — Domains and Subdomains

## Changes

- **Real subdomains**: the monitoring follows them and alerts when a new one appears or one is
  abandoned. **Brands → Subdomains** searches on demand: [`BRAND_MONITORING.md`](BRAND_MONITORING.md).
- **The domains of an organization are registered together with it**: [`DOMAINS.md`](DOMAINS.md).
- The list of domain endings is updated once a week from `publicsuffix.org`, without a new version.
  `THREATFORGE_PUBLIC_SUFFIX_UPDATES=false` turns it off.
- With Enterprise, a monthly billing report of each customer.

## Fixed

- With only a subdomain of a less common ending registered (`shop.brand.com.mx`), the search for
  look-alike domains used `shop` instead of `brand`.
- In SaaS mode, the administrator of a customer could see the license of the installation.

## Upgrade

Back up the database, install Community and Enterprise 0.21.0 together and run
`alembic upgrade head` (migrations `20270102_01_contract` and `20270103_01_suffix`). Enterprise 0.20
rejects this version, which disables every licensed feature. Licenses need no reissue. Confirm that
`/health` reports `0.21.0`.

Webhooks and alerts by e-mail that already exist keep the events chosen before. Select
`subdomain.abandoned` and `subdomain.discovered` in **Integrations** to receive them.
