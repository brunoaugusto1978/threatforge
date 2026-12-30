# ThreatForge Community v0.18.0 — Delivery to MISP

## Changes

- **MISP delivery** (Enterprise): sends suspicious and malicious indicators to one event of a
  MISP server. It is off until an administrator configures it, uses its own key with write
  permission and creates the event visible only to your organization. See
  [`MISP_DELIVERY.md`](MISP_DELIVERY.md).
- The import from MISP skips what ThreatForge itself sent there.

## Upgrade

Install Community and Enterprise 0.18.0 together: Enterprise 0.17 rejects this version, which
disables every licensed feature. There is no migration. Licenses that include
`integration.misp` need no reissue. Confirm that `/health` reports `0.18.0`.
