# Takedown follow-up

ThreatForge prepares the notice, a person sends it, and ThreatForge checks whether the
page went away. **Check now** works in every edition. The schedule needs Enterprise with
`takedown.automation` in the license and the `takedown-worker`.

## Abuse contacts

They come from the registry responsible for the domain and for the IP address, found in
the IANA lists, and from the record of the registrar. If one does not answer, the screen
says **Could not ask** and **Look up again** repeats it. That is different from **No
abuse address is published**. Contacts are never guessed.

## When a page counts as removed

It must be offline from this server in checks at least 30 minutes apart. A phishing kit
can hide from one address, so each offline result is compared with other evidence:

| Evidence | Source | Meaning |
|---|---|---|
| Registry | RDAP status of the domain (hold, redemption or pending delete) | Stopped for everybody |
| Public DNS | `dns.google` | The name, or its address, no longer exists for everybody |
| Other countries (optional) | [Globalping](https://globalping.io) in BR, US, DE and JP | At least two cannot open it and none can |

- If any source says that the page still answers, it is **not** marked as removed.
- Without other evidence it is marked, with the note **Offline as seen from one place
  only**. The history keeps what confirmed each check, and the
  `takedown.status_changed` webhook has it in `confirmed_by`.
- Blocks, timeouts and server errors never count as removal.
- After the removal it is followed for 15 days.

The domain is sent to its registry and to `dns.google`.

## Other countries

Off by default. Set `THREATFORGE_GLOBALPING_TOKEN` (free account) in `.env` and recreate
the `api` and `takedown-worker` services. It applies to the whole installation.

- The full address of the page is sent to Globalping. An address can contain data of a
  victim: consider it before turning this on.
- Globalping refuses domains that are already in public phishing lists. The history then
  shows `probes (refused_address)` and the other evidence is used.
- It is only asked when the registry and DNS did not confirm.
