# Account security

## Two-factor sign-in

Anyone can turn it on in **My account**: confirm the password, read the QR code with an
authenticator app (Google Authenticator, Microsoft Authenticator, Aegis and others that follow
TOTP) and enter the code. ThreatForge then shows ten recovery codes, once. Each replaces the app
one time.

`THREATFORGE_REQUIRE_MFA=true` makes it mandatory for everyone who signs in with a password.
Until the setup is done, the account can do nothing else. In [SaaS mode](SAAS.md) it is always
mandatory. API keys are not affected.

The secret is stored encrypted, by the secret vault when it is configured
([`WEBHOOKS.md`](WEBHOOKS.md), step 1). Without the vault it depends on `JWT_SECRET`: if you
change it, people need a recovery code or the help below.

**Someone lost the phone and the recovery codes.** Confirm who is asking by another channel,
then use **Turn off two-factor** in Users (administrator of the customer) or in Operators
(platform administrator). For the only platform administrator, on the server:

```bash
docker compose exec api python -m app.account reset-mfa person@example.com
```

## Forgotten password

With `SMTP_HOST` and `SMTP_FROM` configured, the sign-in screen offers **Forgot your password?**.
The link uses `APP_BASE_URL`, works once, for 30 minutes, and only the last one sent is valid. The
answer is the same for an address without an account. A new password ends the open sessions and
does not turn off the two-factor sign-in.

Without a mail server, an administrator resets the password in Users.

## Limit of attempts

After 5 wrong passwords in 5 minutes the account waits, and after 5 wrong codes, 15 minutes. The
count is in the database, so it survives a restart and holds with several servers.

With `TRUSTED_PROXY_HOPS` set, the limit of passwords is per person and address, so someone
trying from outside does not block the real person. There are also wider limits, per person (30)
and per address (60).
