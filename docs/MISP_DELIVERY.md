# Delivery to MISP

**MISP delivery** in the Integrations screen sends the indicators of a customer to one event
of a MISP server, on a schedule. Requires Enterprise 0.18.0 with `integration.misp` in the
license, the secret vault ([`WEBHOOKS.md`](WEBHOOKS.md), step 1) and the
`integration-worker` ([`MISP.md`](MISP.md)). Built against MISP 3.0.2.

It is separate from the import, with its own key. It works with or without the import, on the
same server or on another one.

## Set up

1. In MISP, create a user for ThreatForge in your organization with the role **User**, or
   **Publisher** to use the `publish` option. Create an API key for this user **without** the
   read only option.
2. In ThreatForge, open **Integrations → MISP delivery → Configure**. Enter the address and
   the key, save, then use **Test connection**. The test proves the permission and writes
   nothing in MISP.

The rules for internal networks and certificates are in [`MISP.md`](MISP.md).

## What is sent

- IP, domain, URL, MD5, SHA-1, SHA-256 and e-mail with at least the **minimum verdict**
  (`suspicious` or `malicious`). A CVE is not something to detect and is not sent.
- One event per customer, called `ThreatForge - <customer>`. It is created with the
  distribution **Your organization only**. ThreatForge never changes its title, its
  distribution or what people add to it.
- Only what is new or whose verdict changed, up to 200 per request.
- An indicator that stops qualifying or is deleted in ThreatForge loses the detection mark
  (`to_ids`). It is not deleted from the event.
- What the same MISP already lists is not sent there. What ThreatForge sent is not imported
  back.
- A value that MISP refuses is counted on the screen as not accepted, and is not repeated
  until its verdict changes.

## Publishing

MISP removes the published mark of an event at every change, and most exports read only
published events.

- `publish` off (default): a person reviews and publishes the event in MISP, again after
  each delivery that changes it.
- `publish` on: ThreatForge publishes the event at the end of each run, without e-mail. If
  somebody widened the distribution of the event, what is sent later follows it.

## Removing

**Disconnect** deletes the key and stops the delivery. The event stays in MISP as it is:
delete it there if you no longer want it. MISP blocks the return of a deleted event. To send
again, remove it from the event blocklist in MISP first.
