# ThreatForge Community v0.12.0 — Phishing Analysis and Takedown

Detect a cloned page by its content, keep the evidence, prepare the abuse notice
and confirm the removal.

## Flow

    URL + brand -> analysis -> case and evidence -> notice draft
      -> a person sends it -> re-check -> removed -> monitored for 15 days

## Community and Enterprise

| Capability | Community | Enterprise |
|---|---|---|
| On-demand analysis, evidence, notice draft, manual re-check | Yes | Yes |
| Scheduled re-checks and follow-up suggestions (`takedown.automation`) | No | Yes |

## API

- `POST /phishing/analyses`, `GET /phishing/analyses[/{id}]`
- `POST /phishing/analyses/{id}/takedown`
- `GET /phishing/takedowns[/{id}]`, `PATCH /phishing/takedowns/{id}`
- `POST /phishing/takedowns/{id}/recheck`

Viewers read; analysts act. Each tenant may run 10 analyses per minute.

## Limits

- Only static HTML is read. There is no browser, screenshot or image comparison.
- The page's host sees the server IP address and may serve it different content.
- HTTP 403, timeouts and server errors count as inconclusive, not as removal.
- A takedown is marked removed only after 30 minutes or more offline.

## Upgrade

1. Back up PostgreSQL and the evidence volume.
2. If Enterprise is used, install threatforge-enterprise 0.12.0 first and reissue
   the license to include `takedown.automation`.
3. Set `TRUSTED_PROXY_HOPS` when running behind a reverse proxy.
4. Run `alembic upgrade head` (head: `20261227_01_phishing`).
5. Confirm that `/health` reports `0.12.0`.
