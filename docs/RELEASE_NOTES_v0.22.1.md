# ThreatForge Community v0.22.1 — Security Hardening

Fixes from a review of the whole Community code. Upgrade every installation. The list is in the
[changelog](../CHANGELOG.md).

## Before you upgrade

There is no migration. Enterprise 0.22.0 works with this version and licenses need no reissue.

1. **Access from other computers.** Port 8000 now answers only to the computer that runs ThreatForge.
   If you open it from another one, add `THREATFORGE_BIND=0.0.0.0` to `.env`.
2. **Secrets.** If `API_KEY` or `JWT_SECRET` still has a value of `.env.example`, or fewer than 16
   characters, ThreatForge does not start and says which one. If you used an example value in a
   network that other people reach, also check the users and the audit trail, and create the API
   keys again.
3. **Before you change `JWT_SECRET`,** or `API_KEY` while `JWT_SECRET` is empty, configure the
   [vault](WEBHOOKS.md) and restart once. Without it, the two-factor codes and the references of
   leaked passwords stop working ([details](LEAKED_PASSWORDS.md)). Everyone signs in again.
4. **Mail server with its own certificate.** If e-mails stop, install a valid certificate or set
   `SMTP_TLS_VERIFY=false`.

Confirm that `/health` reports `0.22.1`.
