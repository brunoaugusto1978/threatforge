# Delivery of indicators

**Generic / Webhook** in the Integrations screen sends the indicators of a customer to
one HTTPS address, on a schedule. Requires Enterprise 0.16.0 with `integration.generic`
in the license, the secret vault ([`WEBHOOKS.md`](WEBHOOKS.md), step 1) and the
`integration-worker` ([`MISP.md`](MISP.md)).

## Formats

| `format` | Content of the `POST` |
|---|---|
| `stix2` | STIX 2.1 bundle |
| `taxii2` | TAXII 2.1 envelope. Use the address of the collection objects, with the final slash |
| `csv` | `id,type,value,verdict,score,sources,first_seen,updated_at,active` |

STIX has no indicator for a CVE, so only `csv` includes them.

`token` is sent as `Authorization: Bearer`. `secret` adds the same signature headers as
the webhooks.

## What is sent

- Indicators with at least the **minimum verdict**. Those imported from MISP or OpenCTI
  have no verdict until they are enriched: use `any` to send them too.
- Only what is new or changed since the last delivery, up to 500 per request.
- An indicator that stops qualifying, is no longer listed by any origin, or is deleted
  is sent once more with `revoked: true` (`active` is `false` in CSV). The identifier is
  always the same.
- A refused or failed request is repeated later. The receiver may get a batch twice.
- A new address or format gets everything again.

**Test connection** sends an empty message. An answer that refuses its content (400 or
422) also proves that the address and the key work.

## To OpenCTI

Create a **TAXII push** ingestion in OpenCTI, start it, and use
`https://<opencti>/taxii2/root/collections/<id>/objects/` with `taxii2`. Built against
OpenCTI 7.261224.0. The same server cannot be origin and destination for one customer,
because the origins would be mixed; ThreatForge refuses it.

- The score is sent as `x_opencti_score`. A revoked indicator is sent with score 0,
  because OpenCTI ignores a revocation that keeps the same score.
- OpenCTI keeps an indicator revoked when it returns with a score it already had.
  Reactivate it there in that case.
