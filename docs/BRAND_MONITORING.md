# Brand monitoring

A scan looks for domains that imitate a brand. **Quick scan** and **Deep scan**
run on demand in every edition. **Monitoring** repeats the deep scan every 6, 12
or 24 hours and needs Enterprise 0.14.0 or later with `feeds.realtime` in the license.

## What a scan checks

| Source | Use |
|---|---|
| DNS (`dns.google`, or the resolver of the server if it cannot be reached) | Up to 2,000 generated names: the brand under other endings, typing errors, look-alike characters and terms common in scams |
| Name servers and mail servers | Parked domains, and domains able to receive e-mail |
| Registry of each ending (RDAP), found in the IANA list | Registration date. Some endings, such as `.co`, have none |
| URLhaus | Known malicious hosts. Needs `ABUSECH_API_KEY` |
| `crt.sh` | Other names that contain the brand, from public certificates |

The names are sent to the services above.

Limits:

- `crt.sh` is a free service without availability guarantee, and its search for a
  part of a name often fails. The scan continues and the screen says so. While it
  fails, a name that the generator does not predict is not found.
- Names with accents or other alphabets (`xn--`) are not generated.
- If a source does not answer about a name, the name is examined again in the next
  scan.
- 40 names are examined in detail per scan. The others wait for the next one.
- A manual scan stops after about 4 minutes and says how many names were left. The
  monitoring has no such limit.
- If DNS does not answer, or answers for domains that do not exist, the scan
  fails and nothing is changed.

## Page check

A look-alike name is not proof of abuse, so the page can be opened to look for
imitation of the brand and requests for passwords, cards or codes. **Check page**
in the findings does it once, in every edition. In the monitoring it is a choice
per brand: it opens the home page of up to 10 domains per scan, only when there is
a risk signal (recent registration, e-mail, new certificate or URLhaus).

- The site can see the address of this server. Scripts are never executed.
- Phishing raises the domain to `malicious` and keeps the HTML in a new case.
- A harmless page does not lower the risk. The abuse can be at another address of
  the site, or hidden from automatic visits.
- A page is opened again after 1 to 7 days, depending on the last conclusion.

## When it alerts

At or above `ALERT_MIN_VERDICT`, once for each fact (`reason` in the webhook):

| `reason` | Meaning |
|---|---|
| `new` | First time the domain reaches the level |
| `escalated` | A domain already alerted got a worse verdict |
| `returned` | It is back after at least 24 hours offline |

Findings marked as false positive or with a takedown requested do not alert.

## Real subdomains

Each monitoring run also follows the real subdomains of the official domains. **Brands →
Subdomains** lists them, and **Search now** does it on demand in every edition. They are part of
the domain and do not count apart.

- They are found in public certificates (`crt.sh`), and no name is guessed. A subdomain that never
  had a certificate of its own, or that uses a `*.` certificate, may not appear. Register it in the
  official domains of the brand to follow it.
- **Abandoned**: the name is an alias (CNAME) of an address outside the domain that does not exist,
  such as a cancelled cloud service. If that service lets anybody take the name, a stranger can
  publish in your address. ThreatForge does not test whether it can be taken. Remove the DNS
  record, or select **Ignore**.
- Services that still answer in DNS after they were cancelled are not detected.
- The first complete search only records what exists. After it, each new subdomain is alerted once.
  An abandoned one is alerted from the first search.
- Up to 3,000 names of each domain are checked in one search.

Webhooks and alert e-mails that already exist keep the events chosen before. To receive
`subdomain.abandoned` and `subdomain.discovered`, select them in **Integrations**.

## Turn on

1. Start the service with the `brands` profile of `docker-compose.enterprise.yml`:
   `docker compose ... --profile brands up -d brand-worker`.
2. In **Brands**, select **Monitoring**, choose the interval and turn it on. The
   first scan starts in up to a minute.

If the screen says that monitoring is overdue, the `brand-worker` service is not
running.
