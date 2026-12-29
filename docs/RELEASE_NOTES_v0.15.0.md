# ThreatForge Community v0.15.0 — Phishing Check for Look-alike Domains

## Changes

- The brand monitoring can open the page of domains with a risk signal and say
  whether it is phishing, so the alert arrives with the conclusion. See
  [`BRAND_MONITORING.md`](BRAND_MONITORING.md).
- **Check page** in the brand findings, in all editions.
- New installations on PostgreSQL work again. They failed since v0.11.0.

## Upgrade

1. Back up the database.
2. Install Community and Enterprise 0.15.0 together. Enterprise 0.14.0 rejects
   this version, which disables every licensed feature.
3. Run `alembic upgrade head` (migration `20261229_04_monpages`) before starting
   the new version, and confirm that `/health` reports `0.15.0`.
4. The page check stays off for brands already monitored. Turn it on in
   **Brands > Monitoring**.
