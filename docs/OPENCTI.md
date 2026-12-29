# OpenCTI import

Requires Enterprise 0.16.0 with `integration.opencti` in the license, and the secret
vault ([`WEBHOOKS.md`](WEBHOOKS.md), step 1). Built against OpenCTI 7.261224.0.

## Set up

1. In OpenCTI, create a role with only two capabilities: **Access knowledge** and the
   use of API access tokens. The default role does not have the second one, and
   without it the token is refused.
2. Create a group with that role and the markings ThreatForge may see, and a service
   account in that group. Generate its token.
3. In ThreatForge, open **Integrations → OpenCTI → Configure**. Enter the address and
   the token, save, then use **Test connection**.
4. Start the `integration-worker`, as in [`MISP.md`](MISP.md). The same settings allow
   an internal network and an internal certificate authority. HTTPS is always required.

OpenCTI does not say when a marking hides an indicator: it is simply not imported.

## What is imported

STIX indicators that are valid now: IP, domain, host name, URL, e-mail, MD5, SHA-1 and
SHA-256.

| Pattern | Result |
|---|---|
| One value, or several joined by `OR` or `IN` | Every value |
| Hashes and other data of one file joined by `AND` | The hashes |
| Any other `AND` | Skipped: one part alone proves nothing |
| `NOT`, `!=`, `LIKE`, `MATCHES`, `FOLLOWEDBY` and other types | Skipped |

Skipped ones are counted on the screen. Address ranges are counted as invalid values.

- **Minimum score** also withdraws an indicator whose score falls below it later.
- **Only detection** is off because OpenCTI leaves that mark off by default.
- An indicator that expires or is revoked in OpenCTI is marked as no longer listed in
  the next run. One that is deleted there is noticed in the weekly complete run.
  Nothing is deleted in ThreatForge.
- Being listed is shown as **origin** and does not set the verdict.
- Limit: 200,000 indicators per customer.

Nothing is sent to OpenCTI by this integration.
