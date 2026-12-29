# ThreatForge Community v0.13.0 — MISP Import

## Changes

- Real MISP import with the Enterprise 0.13.0 connector. See [`MISP.md`](MISP.md).
- IOCs screen with search, origin filter, paging and IPv6 (all editions).
- OpenCTI and Generic are shown as planned, because they do not exchange data.
- The Dashboard counts only integrations that really synchronized.

## Upgrade

1. Back up the database.
2. Install Community and Enterprise 0.13.0 together. Enterprise 0.12.1 rejects
   this version, which disables every licensed feature.
3. Run `alembic upgrade head` (migration `20261229_02_intsync`) and confirm that
   `/health` reports `0.13.0`.
4. Saved MISP connections have no usable key. Configure them again and start the
   `integration-worker` service.
