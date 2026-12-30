# ThreatForge Community v0.20.0 — Account Security

## Changes

- **Two-factor sign-in** with an authenticator app and recovery codes, optional or mandatory, and
  **password recovery by e-mail**: [`ACCOUNT_SECURITY.md`](ACCOUNT_SECURITY.md).
- The limit of sign-in attempts is kept in the database: it survives a restart.
- **Alerts by e-mail** for the team of an organization, with Enterprise:
  [`EMAIL_ALERTS.md`](EMAIL_ALERTS.md).
- **Community serves one organization**, with any number of users. An installation that already has
  several keeps them; registering another needs Enterprise.
- **The SaaS mode is now part of the Enterprise package.** Its separation of the customers inside
  the database also covers the background workers: [`SAAS.md`](SAAS.md).

## Fixed

- With Docker Compose, `APP_BASE_URL` from `.env` did not reach the application, and the links of
  invitations always pointed to `http://localhost:8000`. Check that value before upgrading.

## Security

- A support operator could use an invitation to take over an account that already existed.

## Upgrade

Back up the database, install Community and Enterprise 0.20.0 together and run
`alembic upgrade head` (migration `20270101_01_account`). Enterprise 0.19 rejects this version,
which disables every licensed feature. Licenses need no reissue. Confirm that `/health` reports
`0.20.0`. If you removed the `webhook-worker` from your deployment, the alerts by e-mail need it.
