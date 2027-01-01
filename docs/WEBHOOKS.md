# Signed webhooks

Each customer can send its own alerts to a SIEM, SOAR or ticket system. An
administrator registers the destination in **Integrations**. The address and the
signing secret are encrypted in the database (AES-256-GCM) with a master key that
stays outside it.

## 1. Configure the vault (server operator)

```bash
mkdir -p ~/threatforge-secrets && chmod 700 ~/threatforge-secrets
(umask 077; openssl rand -base64 32 > ~/threatforge-secrets/vault.key)
```

Create the file before starting Compose. It must be readable by UID 1000, the
user of the container. In `.env`:

```dotenv
THREATFORGE_VAULT_KEY_HOST_FILE=/home/you/threatforge-secrets/vault.key
```

Then run `docker compose up -d`. The `webhook-worker` service delivers the events
and stays idle while the vault is not configured.

Keep a copy of the key, separate from the database backup. If it is lost, the
webhooks must be registered again. To check it:
`docker compose exec api python -m app.vault status`.

**Changing the key:** add the new key as the first line of the file and keep the
old one below it, recreate `api` and `webhook-worker`, run
`docker compose exec api python -m app.vault rotate`, then remove the old line and
recreate them again.

## 2. Events

| Type | When |
|---|---|
| `brand_abuse.detected` | A scan finds a domain at or above `ALERT_MIN_VERDICT`, or a known one gets worse or returns (`reason`) |
| `subdomain.abandoned` | A real subdomain is an alias of an address that does not exist (`host`, `points_to`) |
| `subdomain.discovered` | New real subdomains of a monitored domain (`domain`, `count`, up to 50 `hosts`) |
| `phishing.detected` | A page analysis ends as `phishing_likely` |
| `takedown.status_changed` | A takedown changes status, by a person or by a check. `confirmed_by` says what confirmed a removal |
| `credential.vip_exposed` | A monitored VIP identity appears in a leak. Includes the e-mail, never a password |
| `webhook.test` | **Send test** in the interface |

```json
{"id":"evt_…","type":"phishing.detected","version":1,"created_at":"…","tenant_id":1,
 "data":{"url":"https://…","verdict":"phishing_likely","score":95,"factors":[]}}
```

URLs and domains of malicious pages are sent as they are, for correlation. Do not
render them as links.

## 3. Verify the signature (receiver)

| Header | Content |
|---|---|
| `X-ThreatForge-Event` | Event type |
| `X-ThreatForge-Delivery` | Event id, the same in every retry |
| `X-ThreatForge-Timestamp` | Unix time of this attempt |
| `X-ThreatForge-Signature` | `v1=` + hex HMAC-SHA256 of `timestamp.delivery.body` |

```python
import hashlib, hmac, time

def is_authentic(secret: str, headers, body: bytes) -> bool:
    timestamp = headers["X-ThreatForge-Timestamp"]
    if abs(time.time() - int(timestamp)) > 300:
        return False  # old message sent again by someone else
    message = f"{timestamp}.{headers['X-ThreatForge-Delivery']}.".encode() + body
    expected = "v1=" + hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, headers["X-ThreatForge-Signature"])
```

Use the raw body, before parsing the JSON. Answer with any 2xx status within 10
seconds. An event may arrive more than once: ignore a delivery id already handled.

## 4. Delivery rules

- Retries after 1, 5 and 30 minutes, then 2, 6 and 12 hours. After the seventh
  failure the event is marked as not delivered and can be sent again by hand.
- Redirects and 4xx answers, except 408, 425 and 429, are final.
- Finished deliveries are kept for 30 days.
- Public destinations need HTTPS with a valid certificate, on port 443 or 8443.
- Private addresses are refused. The server operator can allow internal networks
  with `THREATFORGE_WEBHOOK_ALLOWED_NETWORKS=10.20.30.0/24` and trust an internal
  CA with `THREATFORGE_WEBHOOK_CA_HOST_FILE`. Customers cannot change these.
  Loopback and link-local addresses are always refused.
- Internal destinations may use plain HTTP, which exposes the content on that
  network. Prefer HTTPS.

`ALERT_WEBHOOK_URL` still works as before: one unsigned destination for the whole
installation, without retries. Prefer signed webhooks when there is more than one
customer. Slack, Discord and Teams expect their own message format and are not
supported as signed destinations.
