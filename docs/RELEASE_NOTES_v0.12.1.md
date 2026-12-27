# ThreatForge Community v0.12.1 — License Enforcement

Makes trial and commercial licenses behave as issued. Community without a
license is unchanged and has no user or tenant limit.

## Changes

- The Telegram collection worker stops when the license expires. Before, it kept
  collecting until it was restarted.
- `max_users` and `max_tenants` apply to new and reactivated users and tenants.
  Beyond the limit the API answers HTTP 402. Nobody loses access.
- Only active customer users and active tenants count. Platform operators do not
  use a seat.
- Administrators see a warning from 14 days before the license ends and after it
  expires. Data and Community features remain available.
- Invitations for people without an account work again.
- Telegram verification codes ending in `-` are accepted.

## Upgrade

1. Install threatforge-enterprise 0.12.1 with this version when Enterprise is
   used. Do not distribute 0.12.0.
2. Compare `limits` and `usage` in `GET /license/status`. If usage is already
   above the limit, current users keep working and new ones are refused.
3. No migration. Confirm that `/health` reports `0.12.1`.
