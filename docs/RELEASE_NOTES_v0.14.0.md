# ThreatForge Community v0.14.0 — Continuous Brand Monitoring

## Changes

- Scheduled brand monitoring with Enterprise 0.14.0 (`feeds.realtime`). It alerts
  once when a domain appears, gets worse or returns. See
  [`BRAND_MONITORING.md`](BRAND_MONITORING.md).
- Better scans in all editions: the brand name under other endings is now
  checked, every variation is covered, and a failed source is no longer recorded
  as "nothing found".

## Upgrade

1. Back up the database.
2. Install Community and Enterprise 0.14.0 together. Enterprise 0.13.0 rejects
   this version, which disables every licensed feature.
3. Run `alembic upgrade head` (migration `20261229_03_brandmon`) and confirm that
   `/health` reports `0.14.0`.
4. Start the `brand-worker` service and turn monitoring on for each brand.

Scores of existing findings can change on the next scan. See the changelog.
