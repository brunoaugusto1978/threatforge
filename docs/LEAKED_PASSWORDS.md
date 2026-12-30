# Leaked passwords

## How they are stored

An imported password is never kept. ThreatForge stores:

- a **mask** with the first two characters and the last one;
- a **reference**, the same for the same password within one customer. It shows password
  reuse and repeated leaks.

The reference is an HMAC with a random key. The key is encrypted with the secret vault
([`WEBHOOKS.md`](WEBHOOKS.md), step 1) or, without a vault, with a key derived from
`JWT_SECRET`. A copy of the database alone does not allow anyone to test passwords.

- Configure the vault. Without it, changing `JWT_SECRET` creates a new key and older
  records no longer match new ones.
- If the vault key is lost, imports are refused until it is restored.
- Upper and lower case count as the same password in the reference.

Versions before 0.17.0 stored a plain SHA-256, and kept passwords in clear when they were
inside nested fields of an imported JSON. Both are replaced when 0.17.0 starts for the
first time. **Backups made before the upgrade still contain them:** delete them when they
are no longer needed.

## Breach check

Shows how many times each imported password appears in public breaches, with
[Pwned Passwords](https://haveibeenpwned.com/Passwords). Requires Enterprise 0.17.0 with
`feeds.enrichment` in the license, the vault and the `integration-worker`
([`MISP.md`](MISP.md)). The service is free and needs no account.

1. Open **Integrations → Breach check** and choose **Turn on**.
2. Import a leak in **Exposure**. The result appears in each finding.

What leaves the installation is the first five characters of the SHA-1 of each password.
The service answers with hundreds of possible endings and the comparison is made here. It
does not receive the password, the full hash, the e-mail or the customer.

Until the answer arrives, the hash waits encrypted with the vault key. It is deleted
after the answer, or after 7 days without one.

- **Password not found** is not good news by itself: a leak that nobody knows yet may be
  recent. The check does not change the risk score.
- Findings from before the check was turned on have no result. Import the same file again
  to check them.
