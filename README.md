# ThreatForge

**Open Source Cyber Threat Intelligence and Digital Risk Protection Platform**

ThreatForge is an open source platform for Cyber Threat Intelligence, Digital Risk Protection and digital risk investigation. It helps security analysts, SOC teams, fraud teams and researchers organize indicators, enrich observables, monitor brand abuse, prioritize risk and generate actionable intelligence.

## Release status

**Current release: v0.22.1 — Community Preview** (AGPL-3.0-or-later).
This is a preview, not 1.0: feature-rich and tested, but schema/API/UI may still evolve before a stable 1.0.

- Release notes: [`docs/RELEASE_NOTES_v0.22.1.md`](docs/RELEASE_NOTES_v0.22.1.md)
- Changelog: [`CHANGELOG.md`](CHANGELOG.md)
- Roadmap (Community × Enterprise): [`ROADMAP.md`](ROADMAP.md)
- Governance & maintainer: [`GOVERNANCE.md`](GOVERNANCE.md)

### v0.22.1 — Security Hardening

Safer first installation and fixes from a review of the whole code. Read the
[notes](docs/RELEASE_NOTES_v0.22.1.md) before you upgrade.

### v0.22.0 — Customer Data

Export of everything that belongs to one customer, and its deletion after a waiting time (Enterprise).

### v0.21.0 — Domains and Subdomains

The monitoring follows the real subdomains of each brand and alerts when a new one appears or one is
abandoned: [`docs/BRAND_MONITORING.md`](docs/BRAND_MONITORING.md). The domains of an organization are
registered together with it: [`docs/DOMAINS.md`](docs/DOMAINS.md).

### v0.20.0 — Account Security

Two-factor sign-in and password recovery by e-mail
([`docs/ACCOUNT_SECURITY.md`](docs/ACCOUNT_SECURITY.md)). Alerts by e-mail for the team
(Enterprise): [`docs/EMAIL_ALERTS.md`](docs/EMAIL_ALERTS.md). Community serves one organization.

### v0.19.0 — SaaS Foundation

An optional mode (Enterprise) for one installation that serves several customers over the internet, with
the customers also separated by the database. See [`docs/SAAS.md`](docs/SAAS.md).

### v0.18.0 — Delivery to MISP

Send your suspicious and malicious indicators to an event of a MISP server (Enterprise
connector). See [`docs/MISP_DELIVERY.md`](docs/MISP_DELIVERY.md).

### v0.17.1 — Complete Import Undo

Undoing an import also corrects the people shown in Credentials, and findings opened from
Telegram messages are easier to read.

### v0.17.0 — Leaked Password Protection

Leaked passwords are stored as a reference that a copy of the database cannot reverse, and
can be checked against public breaches (Enterprise). See
[`docs/LEAKED_PASSWORDS.md`](docs/LEAKED_PASSWORDS.md).

### v0.16.0 — OpenCTI, STIX Delivery and Verified Takedown

Import indicators from OpenCTI and send yours to a TAXII 2.1, STIX 2.1 or CSV address
(Enterprise connectors). See [`docs/OPENCTI.md`](docs/OPENCTI.md) and
[`docs/INDICATOR_DELIVERY.md`](docs/INDICATOR_DELIVERY.md). A takedown is confirmed with
the registry and public DNS: [`docs/TAKEDOWN.md`](docs/TAKEDOWN.md).

### v0.15.0 — Phishing Check for Look-alike Domains

The brand monitoring can open the page of risky domains and tell phishing from a
similar name. See [`docs/BRAND_MONITORING.md`](docs/BRAND_MONITORING.md).

### v0.14.0 — Continuous Brand Monitoring

Look for new domains that imitate a brand on a schedule and alert once for each
change (Enterprise). Scans cover more names in all editions. See
[`docs/BRAND_MONITORING.md`](docs/BRAND_MONITORING.md).

### v0.13.0 — MISP Import

Import published detection indicators from MISP with their origin, on a schedule
(Enterprise connector). See [`docs/MISP.md`](docs/MISP.md).

### v0.12.2 — Signed Webhooks

Each customer can send its alerts to a SIEM, SOAR or ticket system, signed with
HMAC-SHA256, with retries and delivery history. Addresses and secrets are encrypted
in the database. See [`docs/WEBHOOKS.md`](docs/WEBHOOKS.md).

### v0.12.1 — License Enforcement

Telegram collection stops when the license expires, the user and tenant limits in
the license are applied to new registrations, and administrators see an expiry
warning.

### v0.12.0 — Phishing Analysis and Takedown

Analyze a suspicious page by its content, keep hashed evidence, prepare an abuse
notice and confirm the removal. See the release notes for limits and upgrade order.

### v0.11.1 — IOC Enrichment Verdict and Status Hotfix

ThreatForge Community v0.11.1 corrects IOC enrichment semantics by
distinguishing unavailable or skipped intelligence sources from completed
negative lookups. It preserves positive scoring, normalizes unsupported
zero-score outcomes to `unknown`, and presents public enrichment and feed
synchronization messages in English.

### v0.11.0 — Telegram Intelligence and Intelligence Workspace

ThreatForge Community v0.11.0 introduces an operational **Intelligence
Workspace** for authorized inbound collection, provider-neutral event review,
collector and source health, redacted evidence, tenant isolation and
investigation linkage. Runtime acceptance validated the Community core and
optional Enterprise overlay on the same schema and API release train.

## Optional Enterprise Adapter

ThreatForge Community can optionally integrate with the private ThreatForge Enterprise package when it is installed.

The Community repository does not include Enterprise implementation code.

See [Optional Enterprise Adapter](docs/ENTERPRISE_ADAPTER.md).

## Product Strategy

ThreatForge is delivered as two editions on the same release train, schema and API:

- **Community Edition**: the open source CTI and Digital Risk Protection core, distributed under AGPL-3.0-or-later.
- **Enterprise Edition**: a private/commercial overlay with signed licensing, trial mode, premium providers, continuous intelligence collection and enterprise operational controls.

Enterprise is installed as an overlay package; it is not a fork and does not require a separate database migration path.

See [Product Strategy](PRODUCT_STRATEGY.md).

## Key Features

### CTI / IOC

- **IOC intake** — register IPs, domains, URLs, hashes, e-mails and CVEs through the API.
- **Public connectors** — CISA KEV, URLhaus/abuse.ch, MITRE ATT&CK and EPSS/FIRST.
- **Enrichment** — query relevant sources based on observable type.
- **Explainable scoring** — risk score from 0 to 100 with transparent factors and reasoning.
- **Reports** — generate technical Markdown reports for observables.

### Brand Monitoring / DRP

- **Brand intake** — register brand names, official domains and keywords.
- **Typosquatting detection** — generate variations using homoglyphs, adjacent keys, omissions and lure terms such as `secure`, `login`, `pix`, `invoice`, `2fa` and `support`.
- **Certificate Transparency discovery** — identify real domains mentioning the monitored brand in CT logs.
- **Finding enrichment** — DNS, MX, RDAP, domain age, certificate age and URLhaus correlation.
- **Explainable abuse scoring** — prioritize active, recent and brand-similar domains.
- **Alerts** — Telegram, webhook and SMTP alerts for suspicious or malicious findings.
- **Signed webhooks** — per-customer delivery to SIEM/SOAR with signature, retries and history.

### Web UI, Users and RBAC

- **Web login** — UI served by the API at `http://localhost:8000/`.
- **Authentication** — JWT session stored in `httpOnly` and `SameSite=Strict` cookies.
- **Secure password handling** — Argon2id when available, with PBKDF2-HMAC-SHA256 fallback.
- **Tenant roles** — `admin`, `analyst` and `viewer`.
- **Platform roles** — `platform_admin`, `support_operator` and `support_viewer`.
- **Audit logs** — sensitive actions logged with user, operator, tenant, IP and user-agent context.
- **Web hardening** — CSP, security headers, login rate limiting and generic authentication errors.

### Intelligence Workspace (v0.11.0)

- **Operational overview** — provider-neutral totals, recent collection volume, processing states, active sources and collector health. Overview metric cards are keyboard-accessible and open contextual summaries with direct feed or configuration actions.
- **Intelligence Feed** — tenant-scoped, redacted events with source/provider/state filters, text search and stable cursor pagination.
- **Secure event detail** — inert redacted content, sanitized context, processing metadata and links to findings or cases; raw provider payloads, external identifiers, fingerprints and secrets are never exposed.
- **Control-plane separation** — the **Integrations** view configures connections and authorized sources; collected evidence is reviewed in **Intelligence**.
- **RBAC and audit** — viewer access to operational summaries; analyst/admin access to redacted evidence, with event-list and event-detail reads recorded in the audit trail.
- **Telegram Intelligence** — authorized inbound Bot API collection is distinct from outbound Telegram alert notifications.
- **Explainable automated analysis** — Enterprise classification correlates redacted text with tenant-scoped brands, public monitored assets and approved sensitive terms, recording matched target, threat intent, negation/context signals and a deterministic confidence score.
- **Controlled promotion** — optional fail-safe policy can create an idempotent Exposure finding at the configured threshold and open one deduplicated investigation case at the higher threshold. Automatic notifications remain separate and require human review before response.

Inbound collection flow:

```text
Authorized Telegram source → collection worker → normalized/redacted event
→ Intelligence Workspace → analysis → finding/case
```

Outbound notification flow:

```text
ThreatForge finding → Telegram alert destination
```

### Exposure, Surface and Credential Intelligence

- **Exposure Monitoring** — monitored assets, findings, manual/authorized intake, deduplication and server-side redaction.
- **Attack Surface Discovery** — passive discovery and manual import for subdomains, IPs and certificates.
- **Credential Intelligence** — identity rollup, password-reuse grouping and VIP credential leak handling.
- **Operational Dashboard** — tenant-scoped overview for cases, exposure findings, monitored assets, integrations and intelligence activity. Dashboard KPI cards are keyboard-accessible, open contextual summaries and provide direct navigation to the corresponding operational workspace.

### Investigation Cases and Review Workflow

- **Investigation cases** — manage findings through cases with severity, status, assignee and audit trail.
- **Evidence and notes** — attach evidence metadata, preserve SHA-256 hashes and add internal notes.
- **Operational review history** — append-only case reviews through `GET /cases/{case_id}/reviews` and `POST /cases/{case_id}/reviews`.


### Multi-Tenant Architecture

Community serves **one organization**, with any number of users. Several organizations in one installation need ThreatForge Enterprise.

ThreatForge is multi-tenant. Each customer is represented as an isolated tenant. Sensitive tables include `tenant_id`, and tenant-owned queries are scoped by tenant to prevent cross-tenant data exposure.

There are two main access models:

- **Platform operator** — creates and manages tenants, operators, invitations and API keys. To operate on a specific tenant through the API, the operator uses the `X-Tenant-Id` header.
- **Tenant user** — bound to a single `tenant_id` and only allowed to access data from that tenant.

API keys are tenant-scoped. The `API_KEY` value configured in `.env` works as a platform automation key.

## Quick Start with Docker Compose

You need Docker with Compose. Download ThreatForge and create `.env` with random secrets:

```bash
git clone https://github.com/brunoaugusto1978/threatforge.git
cd threatforge
sh scripts/init-env.sh
```

To write `.env` by hand instead, copy `.env.example` and replace `API_KEY`, `POSTGRES_PASSWORD` and
`JWT_SECRET`, each with its own `openssl rand -hex 32`. ThreatForge does not start with the values of
the example.

Notes:

- use different values for `API_KEY`, `POSTGRES_PASSWORD` and `JWT_SECRET`;
- never commit `.env`;
- for local HTTP usage, keep `COOKIE_SECURE=false`;
- for production over HTTPS, use `COOKIE_SECURE=true`;
- `APP_BASE_URL` is used to build invitation links.
- **`DATABASE_URL` and `POSTGRES_PASSWORD` must be kept in sync.** In the
  normal Docker flow, `docker-compose.yml` explicitly sets the `api` service's
  `DATABASE_URL` from `POSTGRES_PASSWORD` (line `DATABASE_URL:
  postgresql+psycopg2://threatforge:${POSTGRES_PASSWORD}@db:5432/threatforge`),
  which **overrides** whatever `DATABASE_URL` you have in `.env`. So under
  Compose you only need to set `POSTGRES_PASSWORD` in `.env`. If you ever
  run the API outside Compose (bare `uvicorn`, an external Postgres, or
  otherwise sourcing `DATABASE_URL` yourself), the password embedded in
  `DATABASE_URL` must match `POSTGRES_PASSWORD` exactly, or authentication
  against the database will fail.
- **If the Postgres data volume was already created with an old password**,
  changing `POSTGRES_PASSWORD` in `.env` alone will not update the database
  user's password — Postgres only reads that variable on first initialization
  of an empty volume. Change it in the database too, and type the new value when asked:

  ```bash
  docker compose exec db psql -U threatforge -c '\password threatforge'
  ```

Start the application:

```bash
docker compose up -d --build
```

Validate the installation:

```bash
curl http://localhost:8000/health
```

Expected response (version tracks the current release, e.g. `0.22.1`):

```json
{"status":"ok","service":"threatforge","version":"0.22.1"}
```

The API and UI will be available at:

```text
http://localhost:8000
```

The description of the API, for tools that read OpenAPI, is in `http://localhost:8000/openapi.json`.

### Access from other computers

By default only the computer that runs ThreatForge can open it. To open it to your network, add
`THREATFORGE_BIND=0.0.0.0` to `.env` and run `docker compose up -d`. Traffic on port 8000 is not
encrypted. Outside a network that you trust, keep the default and put a reverse proxy with HTTPS in
front of it, with `COOKIE_SECURE=true`, `APP_BASE_URL=https://...` and `TRUSTED_PROXY_HOPS=1`.

## Automated Isolation Selftest

Run the main selftest:

```bash
docker compose exec api python -m app.selftest_isolation
```

Expected result (the full chain of scenarios covered by the selftest):

```text
TENANT ISOLATION + INVITES + OPERATOR ROLES + BRAND EDIT + ARCHIVE/DELETE + CASES + NOTES + EVIDENCE + EXPORT + INTEGRATIONS + EXPOSURE + TIMELINE + RISK + CORRELATION + SURFACE + PROMOTE + CREDINTEL + CREDID + REUSE + VIPALERT + CREDTL + CREDREPORT + LICENSE: ALL TESTS PASSED ✅
```

This test validates:

- first platform operator creation;
- tenant creation;
- tenant admin authentication;
- tenant isolation for brands and observables;
- cross-tenant access blocking by ID;
- tenant-scoped API keys;
- invite flow with hashed token, expiration and single use;
- support operators without tenant assignment being blocked;
- support operators accessing only assigned tenants;
- support operators being blocked from administrative and destructive actions;
- tenant suspension/reactivation by platform admin;
- audit logging;
- immediate access revocation for support operators.



## First Access through the UI

Open:

```text
http://localhost:8000/
```

On a clean installation, the first step is to create the **platform operator**.
The screen asks for a setup code, which only the log of the server shows:

```bash
docker compose logs api | grep "Setup code"
```

This first user becomes `platform_admin` and can:

- create tenants/customers;
- create support operators;
- create access invitations;
- create tenant API keys;
- access the platform operations view;
- review audit logs.

## Recommended Manual Validation Flow

### 1. Platform Admin

Create the first platform operator through the UI.

Then create two tenants (with ThreatForge Enterprise; Community accepts one), for example:

```text
Customer A
Customer B
```

Create one admin user for each tenant.

Expected result:

- platform admin can access the platform operations view;
- tenants are created correctly;
- customer users are bound to the correct tenant.

### 2. Tenant Admin

Log in as Customer A admin and create tenant-owned data, such as brands and observables.

Then log in as Customer B admin and create different data.

Expected result:

- Customer A only sees Customer A data;
- Customer B only sees Customer B data;
- direct access by ID must not reveal data from another tenant.

### 3. Support Operator

Create a support operator.

Grant access only to Customer A.

Expected result:

- support can see only Customer A;
- support cannot see Customer B;
- support cannot create tenants;
- support cannot create operators;
- support cannot create API keys;
- support cannot perform destructive actions;
- after access revocation, support immediately loses access.

## Access Invitations

When creating a tenant without an admin password, ThreatForge generates an e-mail invitation.

The invitation uses:

- random token;
- hashed token stored in the database;
- expiration;
- single use;
- fixed tenant binding;
- activation only after acceptance.

The invitation link is built using `APP_BASE_URL`.

In development environments without SMTP configured, the invitation appears in the API logs.

To follow API logs:

```bash
docker compose logs -f api
```

You can also run MailHog locally:

```bash
docker compose -f docker-compose.yml -f docker-compose.mailhog.yml up -d --build
```

MailHog UI:

```text
http://localhost:8025
```

## Headless Provisioning

The default flow is to create the first platform operator through the UI.

For automated environments, the initial operator can be created on first startup by setting:

```env
BOOTSTRAP_OPERATOR_EMAIL=admin.platform@threatforge.local
BOOTSTRAP_OPERATOR_PASSWORD=<strong_password>
```

Use this mode only when automation is required. For local development, UI onboarding is simpler.

The variables below are legacy from the previous single-tenant flow and should not be used in the current multi-tenant flow:

```env
BOOTSTRAP_ADMIN_EMAIL=
BOOTSTRAP_ADMIN_PASSWORD=
```

## Quick API Usage

Define the platform key:

```bash
export API_KEY="value-defined-in-.env"
```

For platform calls acting on a specific tenant, also define `X-Tenant-Id`.

Example:

```bash
export TENANT_ID=1
```

Sync local feeds:

```bash
curl -X POST -H "X-API-Key: $API_KEY" http://localhost:8000/sync/kev
curl -X POST -H "X-API-Key: $API_KEY" http://localhost:8000/sync/mitre
```

Create an observable in a tenant:

```bash
curl -X POST \
  -H "X-API-Key: $API_KEY" \
  -H "X-Tenant-Id: $TENANT_ID" \
  -H "Content-Type: application/json" \
  -d '{"type": "cve", "value": "CVE-2024-3400"}' \
  http://localhost:8000/observables
```

Enrich and score:

```bash
curl -X POST \
  -H "X-API-Key: $API_KEY" \
  -H "X-Tenant-Id: $TENANT_ID" \
  http://localhost:8000/observables/1/enrich
```

Generate a Markdown report:

```bash
curl \
  -H "X-API-Key: $API_KEY" \
  -H "X-Tenant-Id: $TENANT_ID" \
  http://localhost:8000/reports/observable/1
```

Defanged values are accepted, for example:

```text
hxxp://example[.]com
```

They are normalized automatically.

## Brand Monitoring

Create a brand with official domains:

```bash
curl -X POST \
  -H "X-API-Key: $API_KEY" \
  -H "X-Tenant-Id: $TENANT_ID" \
  -H "Content-Type: application/json" \
  -d '{"name": "Example Bank", "official_domains": ["examplebank.com"], "keywords": ["examplebank"]}' \
  http://localhost:8000/brands
```

Run a scan:

```bash
curl -X POST \
  -H "X-API-Key: $API_KEY" \
  -H "X-Tenant-Id: $TENANT_ID" \
  http://localhost:8000/brands/1/scan
```

List prioritized findings:

```bash
curl \
  -H "X-API-Key: $API_KEY" \
  -H "X-Tenant-Id: $TENANT_ID" \
  "http://localhost:8000/brands/1/findings?min_score=45"
```

Update a finding status:

```bash
curl -X PATCH \
  -H "X-API-Key: $API_KEY" \
  -H "X-Tenant-Id: $TENANT_ID" \
  -H "Content-Type: application/json" \
  -d '{"status": "takedown_requested"}' \
  http://localhost:8000/brands/findings/10
```

Use `?deep=false` for a faster scan.

For recurring scans, schedule:

```text
POST /brands/{id}/scan
```

Alerts are triggered only for findings with a verdict equal to or higher than `ALERT_MIN_VERDICT`.

## Takedown

ThreatForge does not perform automatic takedown.

It supports the defensive workflow by helping teams:

- identify suspicious findings;
- register evidence;
- calculate risk;
- manage status;
- track response progress.

Takedown actions must be executed through authorized channels and with human review.

## Supported Observable Types

| Type | Example | Enrichment Sources |
|---|---|---|
| `ip` | `203.0.113.10` | URLhaus host |
| `domain` | `example[.]com` | URLhaus host |
| `url` | `hxxp://evil.example/x` | URLhaus URL |
| `hash` | MD5/SHA1/SHA256 | URLhaus payload |
| `cve` | `CVE-2024-3400` | CISA KEV + EPSS |
| `email` | `a@b.com` | Intake only in MVP |

## Scoring

The score is the sum of explainable factors, capped from 0 to 100.

| Factor | Points | Source |
|---|---:|---|
| Listed in CISA KEV | +50 | CISA |
| Known ransomware usage in KEV | +10 | CISA |
| EPSS | up to +30 | FIRST |
| Active URL in URLhaus | +45, with bonus if online | abuse.ch |
| Host with malicious URLs in URLhaus | +35 | abuse.ch |
| Known payload in URLhaus | +45 | abuse.ch |

Verdicts:

| Condition | Verdict |
|---|---|
| Score 70–100 | `malicious` |
| Score 40–69 | `suspicious` |
| Score 1–39 | `low` |
| Score 0 after a recognized source completed a negative lookup | `no_known_threat` |
| No recognized source completed a lookup | `unknown` |

## Configuration

| Variable | Required | Description |
|---|---|---|
| `API_KEY` | yes | Platform automation key used through the `X-API-Key` header |
| `POSTGRES_PASSWORD` | yes for Docker Compose | PostgreSQL password used by compose |
| `JWT_SECRET` | recommended | Secret used to sign JWT sessions |
| `DATABASE_URL` | no | Default: compose PostgreSQL. SQLite is supported for development |
| `COOKIE_SECURE` | yes | `false` for local HTTP; `true` for production HTTPS |
| `APP_BASE_URL` | yes | Base URL used to generate invitation links |
| `INVITE_TTL_HOURS` | no | Invitation validity in hours. Default: 168 |
| `CORS_ORIGINS` | no | Comma-separated allowed origins |
| `ABUSECH_API_KEY` | no | abuse.ch Auth-Key for URLhaus |

## Telegram Intelligence analysis policy (Enterprise v0.11.0)

Automatic promotion is disabled by default. The collector reads these variables
from the ignored local Enterprise environment file:

| Variable | Default | Description |
|---|---:|---|
| `THREATFORGE_INTELLIGENCE_AUTO_FINDING` | `false` | Create an idempotent Exposure finding when the explainable score reaches the finding threshold. |
| `THREATFORGE_INTELLIGENCE_AUTO_CASE` | `false` | Open/reuse an investigation case only when automatic finding creation is enabled and the case threshold is reached. |
| `THREATFORGE_INTELLIGENCE_FINDING_THRESHOLD` | `60` | Minimum score for automatic finding creation. |
| `THREATFORGE_INTELLIGENCE_CASE_THRESHOLD` | `80` | Minimum score for automatic case creation; never lower than the finding threshold. |
| `THREATFORGE_INTELLIGENCE_ANALYSIS_BATCH_SIZE` | `25` | Maximum normalized events analyzed in one collector cycle. |

The implementation is fail-safe: negation and approved-testing context prevent
automatic promotion, repeated same-day evidence for the same target/category
reuses the same finding and case, and raw message text is not copied into finding,
case or audit metadata.

## Alert Configuration

| Variable | Description |
|---|---|
| `ALERT_MIN_VERDICT` | Minimum verdict required to alert: `low`, `suspicious` or `malicious` |
| `TELEGRAM_BOT_TOKEN` | Outbound Telegram alert bot token |
| `TELEGRAM_CHAT_ID` | Outbound Telegram alert destination chat ID |
| `ALERT_WEBHOOK_URL` | One unsigned webhook for the whole installation. For signed webhooks per customer see [docs/WEBHOOKS.md](docs/WEBHOOKS.md) |
| `SMTP_HOST` | SMTP server |
| `SMTP_PORT` | SMTP port |
| `SMTP_USER` | SMTP user |
| `SMTP_PASSWORD` | SMTP password |
| `SMTP_FROM` | Sender |
| `SMTP_TO` | Recipient |
| `SMTP_STARTTLS` | Enables STARTTLS |
| `EXPOSURE_PII_MASKING` | `by_role` shows leaked personal data in full only to administrators. Notes and evidence stay as they were written |
| `SMTP_TLS_VERIFY` | `false` accepts any certificate. Only for an internal server |

Each alert channel is independent and best-effort. Failure in one channel does not block scans or the other channels.

These variables configure **outbound notifications only**. Authorized inbound
Telegram Intelligence collection uses its own bot token, stored encrypted or in a file of
the server, and the Enterprise collection worker. The token is never returned.

## Useful Commands

List containers:

```bash
docker compose ps
```

API logs:

```bash
docker compose logs -f api
```

Restart:

```bash
docker compose restart
```

Stop:

```bash
docker compose down
```

Stop and remove local volumes:

```bash
docker compose down -v
```

Use `docker compose down -v` only when you want to delete the local database and start from scratch.

## Open Core Strategy

ThreatForge Community is the open source edition.

ThreatForge Enterprise is the private/commercial overlay focused on:

- license management;
- 90-day trial;
- professional PDF reports;
- advanced case workflow, SLA/queue, approvals and analyst handoff;
- investigation graph;
- enterprise integrations;
- advanced MSSP mode;
- advanced audit and governance;
- premium connectors;
- authorized continuous intelligence collection;
- provider-specific collectors and analyzers;
- Intelligence Workspace entitlements and enterprise operational controls.

Enterprise-only modules must not be committed to this public repository.

## Screenshots

### Dashboard

![ThreatForge dashboard](docs/assets/screenshots/dashboard.png)

The v0.11.0 Dashboard uses interactive, keyboard-accessible KPI cards. Selecting
a metric opens a tenant-scoped contextual summary and a direct action to the
corresponding operational workspace; the Dashboard does not expose raw Telegram
messages, provider identifiers or secret references.

The v0.11.0 runtime acceptance validated **Dashboard**, **Intelligence
Overview**, **Intelligence Feed**, **Event Detail**, **Integrations** and
**Telegram Source Management**. Customer-specific acceptance evidence and
operational secrets remain outside the public product repository.

### Indicators

![ThreatForge indicators](docs/assets/screenshots/iocs.png)

### Brand monitoring

![ThreatForge brand monitoring](docs/assets/screenshots/brands.png)

### Users

![ThreatForge users](docs/assets/screenshots/users.png)

### Audit trail

![ThreatForge audit trail](docs/assets/screenshots/audit.png)

### Operations and tenants

![ThreatForge operations tenants](docs/assets/screenshots/tenants.png)

## Current Status

ThreatForge Community has completed the open source readiness baseline.

Current baseline:

- CI workflow;
- security hardening baseline;
- public readiness validation;
- Community/Enterprise separation;
- optional Enterprise adapter;
- invitation token log redaction;
- Docker deployment;
- tenant isolation selftest;
- open source governance documentation.

See [Public Readiness Check](docs/PUBLIC_READINESS_CHECK.md).

## Roadmap

ThreatForge Community is currently prepared for **v0.22.1 Community Preview**.
ThreatForge v0.22.1 makes the first installation safer.
ThreatForge v0.21.0 follows the real subdomains of each brand and finds the abandoned ones.
ThreatForge v0.20.0 adds the two-factor sign-in, password recovery and alerts by e-mail for the team.
ThreatForge v0.19.0 adds the SaaS mode, with the customers separated by the database.
ThreatForge v0.18.0 adds the delivery of indicators to MISP.
ThreatForge v0.17.1 completes the undo of imports and makes Telegram findings readable.
ThreatForge v0.17.0 protects stored leaked passwords and checks them against public breaches.
ThreatForge v0.16.0 adds the OpenCTI import and the delivery of indicators in STIX, TAXII and CSV.
ThreatForge v0.15.0 checks the page of look-alike domains for phishing.
ThreatForge v0.14.0 adds continuous brand monitoring with the Enterprise schedule.
ThreatForge v0.13.0 adds MISP import with the Enterprise connector.
ThreatForge v0.12.2 adds signed webhooks and an encrypted secret vault.
ThreatForge v0.12.0 adds content-based phishing analysis and a takedown workflow.
ThreatForge v0.11.1 corrects IOC enrichment verdict semantics and public
status messages.
ThreatForge v0.11.0 delivers Telegram Intelligence collection foundations, the provider-neutral Intelligence Workspace, source and collector observability, tenant-scoped correlation and dashboard integration.
The historical v0.7/v0.8/v0.9 milestones and the first v0.10 operational review workflow backend slice have already landed on `main`.
Future work is tracked in the canonical roadmap:

- [ROADMAP.md](ROADMAP.md) — Community × Enterprise roadmap
- [CHANGELOG.md](CHANGELOG.md) — completed milestones
- [docs/RELEASE_NOTES_v0.20.0.md](docs/RELEASE_NOTES_v0.20.0.md) — current public preview release notes

## License

ThreatForge uses a **dual-licensing** model.

- **Community Edition** (this repository) — **GNU Affero General Public License,
  version 3 or later** (`SPDX-License-Identifier: AGPL-3.0-or-later`). Full text
  in [`LICENSE`](LICENSE).
- **Enterprise Edition** (private `threatforge-enterprise` repository) —
  **commercial license**. See [`COMMERCIAL.md`](COMMERCIAL.md).

> **AGPL-3.0 section 13 (network use):** ThreatForge is normally run as a network
> service. If you modify it and offer it to users over a network, you must make
> the Corresponding Source of your modified version available to those users
> under the AGPL. If that is incompatible with your deployment, a commercial
> license is available — contact **commercial@cbgsecurity.com.br**.

### Community vs. Enterprise

Both editions share the **same database and schema**. Enterprise is an overlay
package that unlocks gated features via `app/features.py` and the pluggable
registries — no fork, no migration. Upgrade by installing the Enterprise package
and activating a license (see [`docs/ENTERPRISE_INSTALL.md`](docs/ENTERPRISE_INSTALL.md)).

| Capability | Community (AGPL-3.0) | Enterprise (commercial) |
|---|---|---|
| CTI core (IOCs, scoring, connectors: CISA KEV / URLhaus / MITRE ATT&CK / EPSS) | Yes | Yes |
| Brand monitoring, typosquat, passive scanner (crt.sh / DNS / RDAP) | Yes | Yes |
| Organizations per installation | One | According to the license |
| SaaS mode, with the customers separated by the database | No | Yes |
| Two-factor sign-in and password recovery | Yes | Yes |
| Signed webhooks | Yes | Yes |
| Alerts by e-mail for the team of each organization | No | Yes |
| Monthly billing report of each customer | No | Yes |
| Export and deletion of one customer | No | Yes |
| Tenant isolation, RBAC, audit log, SSO-ready auth | Yes | Yes |
| Exposure Monitoring (DRP): assets, findings, manual/authorized intake, dedup, server-side redaction | Yes | Yes |
| Phishing page analysis, evidence, takedown notice draft and manual re-check | Yes | Yes |
| Scheduled takedown follow-up — `takedown.automation` | Locked | Yes |
| Attack Surface Discovery (passive, manual import) | Yes | Yes |
| Credential Intelligence (identity rollup, password-reuse, VIP hits) — local intake | Yes | Yes |
| Risk score, Timeline, Correlation engine + graph view | Yes | Yes |
| Investigation cases, evidence, notes, operational review history | Yes | Yes |
| Markdown / JSON export, partial STIX 2.1 export | Yes | Yes |
| PDF export (cases, credential dossiers) — `export.pdf` | Locked (402) | Yes |
| MISP and OpenCTI import, MISP and STIX/TAXII/CSV delivery — `integration.*` | Catalog (402) | Yes |
| Intelligence Workspace operational catalog and provider-neutral UI | Visible catalog / locked event access | Yes |
| Telegram Intelligence authorized inbound collection — `collection.telegram` | Locked (402) | Yes |
| Telegram Intelligence analysis — `analysis.telegram` | Locked (402) | Yes |
| Outbound Telegram finding notifications | Yes | Yes |
| Collector/source health and collection observability | Visible status / locked operations | Yes |
| Premium enrichment — `enrichment.premium` | Locked (402) | Yes |
| Automated feeds (stealer / breach / paste / dark & deep web) | No | Yes |
| Continuous monitoring & real-time alerts | No | Yes |
| Breach check of imported passwords (hash prefix only) — `feeds.enrichment` | Catalog (402) | Yes |
| Active surface scanning (ports / Shodan / Censys, allowlisted) | No | Yes |
| Commercial support, SLAs, indemnification | Community support | Yes |

Locked Community features are **visible** in the UI with an upgrade call-to-action
and return **HTTP 402** when invoked without an active license.

### Licensing FAQ (short)

- **Can I use it internally?** Yes.
- **Can I study and modify it?** Yes.
- **Can I contribute?** Yes — under AGPL-3.0-or-later with a DCO sign-off (see [`CONTRIBUTING.md`](CONTRIBUTING.md)).
- **Can I sell a SaaS based on ThreatForge Community?** Only by complying with the AGPL (including section 13 — publish your modified source to your users) **or** by purchasing a commercial license.
- **How do I upgrade to Enterprise?** Install the Enterprise package and activate a license. **No database migration or platform reinstall** — same schema. See [`docs/ENTERPRISE_INSTALL.md`](docs/ENTERPRISE_INSTALL.md).
- **Who maintains ThreatForge?** ThreatForge is developed and maintained by **CBG Assessoria e Consultoria**, founded by **Bruno Augusto Lobo Soares**. Website: https://cbgsecurity.com.br.

Full details and worked examples: [`docs/LICENSE_FAQ.md`](docs/LICENSE_FAQ.md).
Commercial licensing: **commercial@cbgsecurity.com.br** · Security: **security@cbgsecurity.com.br** · Community: **opensource@cbgsecurity.com.br**.

### Conversation-aware Telegram intelligence (v0.11.0)

ThreatForge v0.11.0 adds privacy-preserving credential-exposure detection and bounded
conversation correlation. E-mail local parts are removed while approved domains
remain available as safe indicators; provider actors are represented only by a
one-way pseudonymous reference. Related credential-exposure, claimed-access and
market-continuation events reuse one finding and one investigation case.

`TF-VERIFY` source controls are generated dynamically from the Integrations
control plane and are valid only for the matching tenant, connection, source and
unexpired pending request. The plaintext nonce is returned once and only its
SHA-256 hash is stored. Static `TF-VERIFY-*` text never receives control status.

Acceptance conversations and customer-specific evidence are maintained outside
the product repositories. Source-controlled tests use neutral synthetic targets
and identifiers only.

### Investigation case correlation visibility (v0.11.0)

ThreatForge v0.11.0 makes deduplicated intelligence activity visible from the Cases and
Dashboard surfaces. A repeated event can reuse an existing finding and case
without creating duplicate investigations; the case list now shows the linked
intelligence source, exposure finding reference, correlated-event count and last
activity. The case detail adds the decision, confidence, correlation family,
first/last event timestamps and a safe list of tenant-scoped event IDs.

The Dashboard distinguishes the number of investigation cases from the number of
intelligence events correlated into those cases. All values are computed from
real tenant-scoped relations. These responses never read or expose message text,
provider payloads, actor identifiers, chat identifiers, fingerprints or secret
material.

### License-aware premium actions (v0.11.0)

Premium actions use canonical feature keys end to end. The Cases UI reads the
viewer-safe `/license/capabilities` projection for presentation only; the PDF
endpoint remains the authority and records `feature.allowed` or `feature.denied`.
A valid license granting `export.pdf` displays `Export PDF` without a lock and
must generate a real PDF. License material, signatures, paths and installation
secrets are never returned to the browser.

### Intelligence-aware case PDF reports (v0.11.0)

Enterprise case PDF export now uses tenant-scoped case correlation metadata rather
than a placeholder finding. A single-case report includes the tenant name, case
status, canonical severity, risk score, linked finding, source, analysis decision,
confidence, correlation family, correlated-event count, first/last activity, safe
event references, human-review requirement and actionable recommendations.

Severity values used by the Community case workflow (`baixo`, `medio`, `alto`,
`critico`) are normalized to the Enterprise report vocabulary. Provider message
content, actor/chat identifiers, raw payloads, fingerprints, storage paths and
license identifiers are never included in the report. The export remains one PDF
per investigation case; a consolidated multi-case report is a separate product
capability.

Report header semantics are explicit: `Tenant` identifies the monitored tenant,
while `Prepared for` resolves to the institutional customer from the verified
Enterprise license. A report-provided recipient is used only as a compatibility
fallback when the signed license has no customer name. Long case titles are
wrapped within the printable cover width so the report heading is never clipped.
