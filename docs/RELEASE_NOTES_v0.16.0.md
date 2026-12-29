# ThreatForge Community v0.16.0 — OpenCTI, STIX Delivery and Verified Takedown

## Changes

- Import from OpenCTI, with origin and withdrawal. See [`OPENCTI.md`](OPENCTI.md).
- Delivery of indicators in STIX 2.1, TAXII 2.1 or CSV. See
  [`INDICATOR_DELIVERY.md`](INDICATOR_DELIVERY.md).
- A takedown is confirmed with the registry and public DNS, and optionally from other
  countries. Abuse contacts come from the responsible registry. See
  [`TAKEDOWN.md`](TAKEDOWN.md).
- The running version is shown at the bottom of every screen.

## Upgrade

1. Back up the database.
2. Install Community and Enterprise 0.16.0 together. Enterprise 0.15.0 rejects this
   version, which disables every licensed feature.
3. Run `alembic upgrade head` (migration `20261230_01_outbound`) before starting the new
   version, and confirm that `/health` reports `0.16.0`.
