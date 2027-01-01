# SaaS mode

For one installation that serves several customers over the internet. It is part of ThreatForge
Enterprise and needs the package and a license: Community serves one organization. An
installation that belongs to one company does not need it.

> **Not ready for real customers yet.** Still missing: export and deletion of a
> customer. Use it to prepare and test the environment.

## What changes

- **The database separates the customers too.** Each request of a customer, and each job that a
  background worker does for it, runs with a PostgreSQL role that only reaches the rows of that customer (row-level security). If a query
  forgets the filter, the rows of the others stay out of reach. The audit cannot be changed or
  deleted by that role.
- **Secrets of the server are out of reach.** A customer types its own token, stored encrypted
  and bound to it.
- **The alert channels of the server are silent.** `SMTP_TO`, `TELEGRAM_CHAT_ID` and
  `ALERT_WEBHOOK_URL` would mix the alerts of all customers. Each customer uses its
  [webhooks](WEBHOOKS.md) and [alerts by e-mail](EMAIL_ALERTS.md). Invitations by e-mail continue.
- **Each customer has its contracted domains, and a monthly billing report** ([`DOMAINS.md`](DOMAINS.md)).
- **Two-factor sign-in is mandatory** for people ([`ACCOUNT_SECURITY.md`](ACCOUNT_SECURITY.md)).
- **The first operator comes from the environment**, not from the public screen.

## Turn on

In `.env`:

```
THREATFORGE_SAAS_MODE=true
COOKIE_SECURE=true
APP_BASE_URL=https://cti.example.com
JWT_SECRET=<openssl rand -hex 32>
API_KEY=<another openssl rand -hex 32>
THREATFORGE_VAULT_KEY_HOST_FILE=/secure/path/threatforge-vault.key
BOOTSTRAP_OPERATOR_EMAIL=operator@example.com
BOOTSTRAP_OPERATOR_PASSWORD=<strong password>
TRUSTED_PROXY_HOPS=1
SMTP_HOST=smtp.example.com
SMTP_FROM=noreply@example.com
```

Put an HTTPS proxy in front and do not publish port 8000. The application does not start, and
says what is wrong, without PostgreSQL, HTTPS, strong secrets, the vault and a mail server, or with internal
networks allowed for webhooks and integrations.

Remove the operator password from `.env` after the first start. Changing `JWT_SECRET` signs
everyone out.

## Database

At each start the application creates or completes the role `threatforge_tenant` and one policy
per table. The user of `DATABASE_URL` must own the tables. If it is not a superuser, it needs
`CREATEROLE`. A backup restored in another server needs the role first:

```sql
CREATE ROLE threatforge_tenant NOLOGIN;
```

## Limits of the barrier

- Sign-in, operators outside a customer and the step in which a worker chooses its next job use
  the normal role and depend on the filters of the application.
- It protects against a mistake in a query. It does not contain someone who can run any SQL in
  the connection of the application.
- ThreatForge on the internet cannot reach a MISP or a SIEM in the internal network of a customer.
