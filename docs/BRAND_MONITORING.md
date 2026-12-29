# Brand monitoring

A scan looks for domains that imitate a brand. **Quick scan** and **Deep scan**
run on demand in every edition. **Monitoring** repeats the deep scan every 6, 12
or 24 hours and needs Enterprise 0.14.0 with `feeds.realtime` in the license.

## What a scan checks

| Source | Use |
|---|---|
| DNS (`dns.google`, or the resolver of the server if it cannot be reached) | Up to 2,000 generated names: the brand under other endings, typing errors, look-alike characters and terms common in scams |
| Name servers and mail servers | Parked domains, and domains able to receive e-mail |
| Registry of each ending (RDAP), found in the IANA list | Registration date. Some endings, such as `.co`, have none |
| URLhaus | Known malicious hosts. Needs `ABUSECH_API_KEY` |
| `crt.sh` | Other names that contain the brand, from public certificates |

The names are sent to the services above. No page of a suspicious domain is opened.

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

## When it alerts

At or above `ALERT_MIN_VERDICT`, once for each fact (`reason` in the webhook):

| `reason` | Meaning |
|---|---|
| `new` | First time the domain reaches the level |
| `escalated` | A domain already alerted got a worse verdict |
| `returned` | It is back after at least 24 hours offline |

Findings marked as false positive or with a takedown requested do not alert.

## Turn on

1. Start the service with the `brands` profile of `docker-compose.enterprise.yml`:
   `docker compose ... --profile brands up -d brand-worker`.
2. In **Brands**, select **Monitoring**, choose the interval and turn it on. The
   first scan starts in up to a minute.

If the screen says that monitoring is overdue, the `brand-worker` service is not
running.
