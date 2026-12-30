# MISP import

Requires Enterprise 0.13.0 with `integration.misp` in the license, and the secret
vault ([`WEBHOOKS.md`](WEBHOOKS.md), step 1). Built against MISP 3.0.2.

## Set up

1. In MISP, create an API key for ThreatForge with the **read only** option.
2. In ThreatForge, open **Integrations → MISP → Configure**. Enter the address and
   the key, save, then use **Test connection**.
3. Start the worker on the server:

```bash
docker compose --env-file .env --env-file .env.enterprise.local \
  -f docker-compose.yml -f docker-compose.enterprise.yml \
  --profile integrations up -d integration-worker
```

A MISP on the internal network is refused until the server operator allows it with
`THREATFORGE_INTEGRATION_ALLOWED_NETWORKS=10.20.40.0/24`. For an internal
certificate authority use `THREATFORGE_INTEGRATION_CA_HOST_FILE`. HTTPS with a
valid certificate is always required. Loopback addresses are always refused.

## What is imported

Published attributes marked for detection (`to_ids`): IP, domain, host name, URL,
MD5, SHA-1, SHA-256, e-mail and CVE, also inside combined types such as
`domain|ip`. Attributes on a MISP warninglist and other types are skipped and
counted. Address ranges are counted as invalid values.

- Being listed in MISP is shown as **origin**. It does not set the verdict.
- Each run asks for events published since the last one. Once a week everything is
  read again.
- An indicator removed from an event is marked as no longer listed when that event
  is published again, or in the weekly run. Nothing is deleted.
- Limit: 200,000 indicators per customer.

This integration sends nothing to MISP. To send your indicators, see
[`MISP_DELIVERY.md`](MISP_DELIVERY.md). What ThreatForge sent is skipped by the import.
