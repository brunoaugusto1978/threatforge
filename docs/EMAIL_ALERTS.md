# Alerts by e-mail

Tells people of an organization about its new alerts. Part of ThreatForge Enterprise.

## Turn on

1. The server operator sets `SMTP_HOST`, `SMTP_FROM` and the other `SMTP_*` values in `.env`, and
   `APP_BASE_URL` with the address that people use. Then `docker compose up -d`.
2. An administrator opens **Integrations → Alerts by e-mail**, chooses who receives and which
   events, and uses **Send test**.

Events are the same as in the [webhooks](WEBHOOKS.md): brand abuse, phishing, takedown and leaked
credential of a monitored person. The vault is not needed.

## How it works

- Only active users of the organization can receive. To reach a shared mailbox, invite it as a
  viewer. Who is deactivated stops receiving.
- Alerts of the same moment go in one message, at most one every 10 minutes. A message lists up to
  25 alerts and says how many more there are.
- Malicious addresses are written so that they cannot be opened by accident. A password is never
  included.
- Everyone who receives sees the others in the same message.
- If the mail server fails, it is tried again after 1, 5 and 30 minutes, then 2, 6 and 12 hours.
- When it is turned off, what was waiting is discarded.

`SMTP_TO` still works as before: one list for the whole installation. In [SaaS mode](SAAS.md) it is
silent. To avoid two messages about the same alert, use one or the other.
